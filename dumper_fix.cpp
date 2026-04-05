// dumper_fix.cpp - Android ELF Library Dumper with Import Fixer
// Compile with NDK for arm64-v8a

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <elf.h>
#include <errno.h>

// ELF structure definitions for 64-bit
#if defined(__LP64__)
#define ELF_BITS 64
#define Elf_Ehdr Elf64_Ehdr
#define Elf_Shdr Elf64_Shdr
#define Elf_Phdr Elf64_Phdr
#define Elf_Dyn Elf64_Dyn
#define Elf_Sym Elf64_Sym
#define Elf_Rela Elf64_Rela
#define Elf_Addr Elf64_Addr
#define Elf_Off Elf64_Off
#define ELF_R_SYM ELF64_R_SYM
#define ELF_R_TYPE ELF64_R_TYPE
#else
#define ELF_BITS 32
#define Elf_Ehdr Elf32_Ehdr
#define Elf_Shdr Elf32_Shdr
#define Elf_Phdr Elf32_Phdr
#define Elf_Dyn Elf32_Dyn
#define Elf_Sym Elf32_Sym
#define Elf_Rela Elf32_Rela
#define Elf_Addr Elf32_Addr
#define Elf_Off Elf32_Off
#define ELF_R_SYM ELF32_R_SYM
#define ELF_R_TYPE ELF32_R_TYPE
#endif

// Relocation types for AArch64
#define R_AARCH64_JUMP_SLOT 1026  // R_AARCH64_GLOB_DAT + 1
#define R_AARCH64_GLOB_DAT 1025
#define R_AARCH64_ABS64 257

struct LibraryInfo {
    std::string path;
    Elf_Addr base;
    Elf_Addr end;
    size_t size;
    bool isSystem;
};

struct MapEntry {
    Elf_Addr start;
    Elf_Addr end;
    std::string perms;
    std::string path;
};

struct ImportInfo {
    std::string name;
    std::string library;
    Elf_Addr absoluteAddr;
    Elf_Addr rva;
    Elf_Addr gotOffset;
};

class DumperFix {
private:
    pid_t pid_;
    int memFd_;
    std::vector<MapEntry> maps_;
    std::vector<LibraryInfo> nonSystemLibs_;
    std::map<std::string, LibraryInfo> libMap_;
    std::vector<ImportInfo> imports_;

public:
    DumperFix() : pid_(0), memFd_(-1) {}
    ~DumperFix() {
        if (memFd_ >= 0) close(memFd_);
    }

    size_t getLibCount() const { return nonSystemLibs_.size(); }

    bool init(const char* packageName) {
        // Check root
        if (getuid() != 0) {
            fprintf(stderr, "[-] Root required! Run as root.\n");
            return false;
        }

        // Find PID
        pid_ = findPid(packageName);
        if (pid_ <= 0) {
            fprintf(stderr, "[-] Process '%s' not found\n", packageName);
            return false;
        }
        printf("[+] PID: %d\n", pid_);

        // Open /proc/pid/mem
        char memPath[256];
        snprintf(memPath, sizeof(memPath), "/proc/%d/mem", pid_);
        memFd_ = open(memPath, O_RDONLY);
        if (memFd_ < 0) {
            fprintf(stderr, "[-] Failed to open %s: %s\n", memPath, strerror(errno));
            return false;
        }

        // Parse maps
        if (!parseMaps()) {
            fprintf(stderr, "[-] Failed to parse /proc/%d/maps\n", pid_);
            return false;
        }

        // Build library list
        buildLibraryList();

        return true;
    }

    void listLibraries() {
        printf("\nNon-system libs:\n");
        for (size_t i = 0; i < nonSystemLibs_.size(); i++) {
            const auto& lib = nonSystemLibs_[i];
            printf("%zu. %s [base=0x%llx, size=0x%zx]\n",
                   i + 1, lib.path.c_str(), (unsigned long long)lib.base, lib.size);
        }
    }

    bool processLibrary(size_t index, const char* outputDir) {
        if (index < 1 || index > nonSystemLibs_.size()) {
            fprintf(stderr, "[-] Invalid library index\n");
            return false;
        }

        const LibraryInfo& lib = nonSystemLibs_[index - 1];
        printf("\n[+] Processing: %s\n", lib.path.c_str());
        printf("[+] Base: 0x%llx, Size: 0x%zx\n", (unsigned long long)lib.base, lib.size);

        // Read library from memory
        std::vector<uint8_t> dump;
        if (!dumpLibrary(lib, dump)) {
            fprintf(stderr, "[-] Failed to dump library\n");
            return false;
        }
        printf("[+] Dumped %zu bytes\n", dump.size());

        // Parse ELF and fix imports
        if (!parseAndFixELF(dump, lib)) {
            fprintf(stderr, "[-] Failed to parse/fix ELF\n");
            return false;
        }

        // Extract library name for output files
        std::string libName = getFileName(lib.path);
        size_t dotPos = libName.find_last_of('.');
        std::string baseName = (dotPos != std::string::npos) ? libName.substr(0, dotPos) : libName;

        // Save original dump
        char dumpPath[512];
        snprintf(dumpPath, sizeof(dumpPath), "%s/%s.dump", outputDir, baseName.c_str());
        if (!saveFile(dumpPath, dump)) {
            fprintf(stderr, "[-] Failed to save dump\n");
            return false;
        }
        printf("[+] Raw dump saved: %s\n", dumpPath);

        // Save fixed library
        char fixedPath[512];
        snprintf(fixedPath, sizeof(fixedPath), "%s/%s_fixed.so", outputDir, baseName.c_str());
        if (!saveFile(fixedPath, dump)) {
            fprintf(stderr, "[-] Failed to save fixed library\n");
            return false;
        }
        printf("[+] Fixed library saved: %s\n", fixedPath);

        // Save import map
        char mapPath[512];
        snprintf(mapPath, sizeof(mapPath), "%s/%s.imports", outputDir, baseName.c_str());
        if (!saveImportMap(mapPath, lib)) {
            fprintf(stderr, "[-] Failed to save import map\n");
            return false;
        }
        printf("[+] Import map saved: %s\n", mapPath);

        printf("\n[+] Done!\n");
        return true;
    }

private:
    pid_t findPid(const char* packageName) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "pidof %s", packageName);
        FILE* fp = popen(cmd, "r");
        if (!fp) return -1;

        pid_t pid = 0;
        if (fscanf(fp, "%d", &pid) != 1) {
            pid = -1;
        }
        pclose(fp);
        return pid;
    }

    bool parseMaps() {
        char mapsPath[256];
        snprintf(mapsPath, sizeof(mapsPath), "/proc/%d/maps", pid_);

        FILE* fp = fopen(mapsPath, "r");
        if (!fp) return false;

        char line[512];
        while (fgets(line, sizeof(line), fp)) {
            MapEntry entry;
            char perms[5];
            char path[256];
            unsigned long start, end;

            // Format: start-end perms offset dev inode path
            int n = sscanf(line, "%lx-%lx %4s %*s %*s %*s %255s",
                          &start, &end, perms, path);
            if (n >= 3) {
                entry.start = start;
                entry.end = end;
                entry.perms = perms;
                if (n == 4) {
                    entry.path = path;
                } else {
                    entry.path = "";
                }
                maps_.push_back(entry);
            }
        }

        fclose(fp);
        return true;
    }

    void buildLibraryList() {
        std::map<std::string, LibraryInfo> libMap;

        for (const auto& entry : maps_) {
            if (entry.path.empty()) continue;
            if (entry.path[0] != '/') continue;
            if (entry.perms.find('r') == std::string::npos) continue;

            // Check if it's an ELF file
            if (entry.path.find(".so") == std::string::npos &&
                !endsWith(entry.path, "app_process")) {
                continue;
            }

            // Skip system libraries
            if (isSystemPath(entry.path)) {
                continue;
            }

            auto it = libMap.find(entry.path);
            if (it == libMap.end()) {
                LibraryInfo lib;
                lib.path = entry.path;
                lib.base = entry.start;
                lib.end = entry.end;
                lib.isSystem = false;
                libMap[entry.path] = lib;
            } else {
                // Extend range
                it->second.end = std::max(it->second.end, entry.end);
            }
        }

        for (auto& [path, lib] : libMap) {
            lib.size = lib.end - lib.base;
            nonSystemLibs_.push_back(lib);
            libMap_[path] = lib;
        }

        // Sort by base address
        std::sort(nonSystemLibs_.begin(), nonSystemLibs_.end(),
                  [](const LibraryInfo& a, const LibraryInfo& b) {
                      return a.base < b.base;
                  });
    }

    bool isSystemPath(const std::string& path) {
        const char* systemPaths[] = {
            "/system", "/vendor", "/apex", "/product", "/odm", "/data/apex"
        };
        for (const auto& sysPath : systemPaths) {
            if (path.find(sysPath) == 0) {
                return true;
            }
        }
        return false;
    }

    bool dumpLibrary(const LibraryInfo& lib, std::vector<uint8_t>& dump) {
        dump.resize(lib.size);

        size_t offset = 0;
        for (const auto& entry : maps_) {
            if (entry.path == lib.path && entry.perms.find('r') != std::string::npos) {
                size_t segSize = entry.end - entry.start;
                size_t dumpOffset = entry.start - lib.base;

                if (pread(memFd_, dump.data() + dumpOffset, segSize, entry.start) !=
                    (ssize_t)segSize) {
                    fprintf(stderr, "[-] Failed to read segment at 0x%llx\n", (unsigned long long)entry.start);
                    return false;
                }
            }
        }

        return true;
    }

    bool parseAndFixELF(std::vector<uint8_t>& dump, const LibraryInfo& lib) {
        if (dump.size() < sizeof(Elf_Ehdr)) {
            fprintf(stderr, "[-] Dump too small\n");
            return false;
        }

        Elf_Ehdr* ehdr = reinterpret_cast<Elf_Ehdr*>(dump.data());

        // Verify ELF magic
        if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0) {
            fprintf(stderr, "[-] Invalid ELF magic\n");
            return false;
        }

        // Check architecture
        #if defined(__aarch64__)
        if (ehdr->e_machine != EM_AARCH64) {
            fprintf(stderr, "[-] Wrong architecture (expected AARCH64)\n");
            return false;
        }
        #elif defined(__arm__)
        if (ehdr->e_machine != EM_ARM) {
            fprintf(stderr, "[-] Wrong architecture (expected ARM)\n");
            return false;
        }
        #endif

        // Find PT_DYNAMIC segment
        Elf_Phdr* phdrs = reinterpret_cast<Elf_Phdr*>(dump.data() + ehdr->e_phoff);
        Elf_Addr dynamicAddr = 0;
        size_t dynamicSize = 0;

        for (int i = 0; i < ehdr->e_phnum; i++) {
            if (phdrs[i].p_type == PT_DYNAMIC) {
                dynamicAddr = phdrs[i].p_vaddr;
                break;
            }
        }

        if (dynamicAddr == 0) {
            fprintf(stderr, "[-] No PT_DYNAMIC segment found\n");
            return false;
        }

        // Convert virtual address to file offset
        Elf_Off dynamicOffset = vaToFileOffset(dump, dynamicAddr);
        if (dynamicOffset == 0) {
            fprintf(stderr, "[-] Cannot find .dynamic offset\n");
            return false;
        }

        // Parse .dynamic
        Elf_Dyn* dynamic = reinterpret_cast<Elf_Dyn*>(dump.data() + dynamicOffset);

        Elf_Addr pltGot = 0;
        Elf_Addr jmpRel = 0;
        Elf_Addr relaDyn = 0;
        size_t pltRelCount = 0;
        size_t relaDynSize = 0;
        Elf_Addr symTab = 0;
        Elf_Addr strTab = 0;

        std::vector<std::string> neededLibs;

        for (size_t i = 0; dynamic[i].d_tag != DT_NULL; i++) {
            switch (dynamic[i].d_tag) {
                case DT_PLTGOT:
                    pltGot = dynamic[i].d_un.d_ptr;
                    break;
                case DT_JMPREL:
                    jmpRel = dynamic[i].d_un.d_ptr;
                    break;
                case DT_PLTRELSZ:
                    pltRelCount = dynamic[i].d_un.d_val / sizeof(Elf_Rela);
                    break;
                case DT_RELA:
                    relaDyn = dynamic[i].d_un.d_ptr;
                    break;
                case DT_RELASZ:
                    relaDynSize = dynamic[i].d_un.d_val;
                    break;
                case DT_SYMTAB:
                    symTab = dynamic[i].d_un.d_ptr;
                    break;
                case DT_STRTAB:
                    strTab = dynamic[i].d_un.d_ptr;
                    break;
                case DT_NEEDED:
                    // d_un.d_val is string table offset
                    break;
            }
        }

        printf("[+] Parsing dynamic section...\n");
        printf("    DT_PLTGOT: 0x%llx\n", (unsigned long long)pltGot);
        printf("    DT_JMPREL: 0x%llx\n", (unsigned long long)jmpRel);
        printf("    DT_PLTRELSZ: %zu entries\n", pltRelCount);

        // Fix .rela.plt (JUMP_SLOT)
        if (jmpRel != 0 && pltRelCount > 0) {
            printf("[+] Fixing %zu PLT relocations...\n", pltRelCount);

            for (size_t i = 0; i < pltRelCount; i++) {
                Elf_Off relaOffset = vaToFileOffset(dump, jmpRel + i * sizeof(Elf_Rela));
                if (relaOffset == 0) continue;

                // Read actual relocation from memory
                Elf_Rela memRela;
                if (!readMemory(lib.base + jmpRel + i * sizeof(Elf_Rela),
                               &memRela, sizeof(memRela))) {
                    continue;
                }

                // Get symbol index and type
                uint32_t symIdx = ELF_R_SYM(memRela.r_info);
                uint32_t type = ELF_R_TYPE(memRela.r_info);

                // Only process JUMP_SLOT and GLOB_DAT
                #if defined(__aarch64__)
                if (type != R_AARCH64_JUMP_SLOT && type != R_AARCH64_GLOB_DAT) {
                    continue;
                }
                #elif defined(__arm__)
                if (type != R_ARM_JUMP_SLOT && type != R_ARM_GLOB_DAT) {
                    continue;
                }
                #endif

                // Get symbol name
                std::string symName = getSymbolName(dump, symTab, strTab, symIdx);

                // Read current GOT value from target process memory
                Elf_Addr gotVa = pltGot + (i * sizeof(Elf_Addr));
                Elf_Addr currentVal;
                if (!readMemory(gotVa, &currentVal, sizeof(currentVal))) {
                    continue;
                }

                // Find which library this address belongs to
                std::string targetLib;
                Elf_Addr targetBase = 0;
                findLibraryForAddress(currentVal, targetLib, targetBase);

                // Calculate RVA
                Elf_Addr rva;
                if (targetBase != 0) {
                    rva = currentVal - targetBase;
                } else if (currentVal != 0) {
                    rva = 0xDEADBEEF;  // Marker for unknown
                } else {
                    rva = 0xFFFFFFFF;  // Null import
                }

                // Write RVA back to dump at GOT entry location
                Elf_Off gotFileOffset = vaToFileOffset(dump, gotVa);
                if (gotFileOffset != 0) {
                    memcpy(dump.data() + gotFileOffset, &rva, sizeof(rva));
                }

                // Also patch the relocation addend if applicable
                if (type == R_AARCH64_GLOB_DAT || type == R_ARM_GLOB_DAT) {
                    // For GLOB_DAT, patch the target address itself
                    Elf_Off targetOffset = vaToFileOffset(dump, memRela.r_offset);
                    if (targetOffset != 0) {
                        memcpy(dump.data() + targetOffset, &rva, sizeof(rva));
                    }
                }

                // Store import info
                ImportInfo info;
                info.name = symName;
                info.library = targetLib;
                info.absoluteAddr = currentVal;
                info.rva = rva;
                info.gotOffset = gotFileOffset;
                imports_.push_back(info);

                printf("    -> %s: abs=0x%llx", symName.c_str(), (unsigned long long)currentVal);
                if (!targetLib.empty()) {
                    printf(" -> %s base=0x%llx -> RVA=0x%llx",
                           targetLib.c_str(), (unsigned long long)targetBase, (unsigned long long)rva);
                } else if (currentVal != 0) {
                    printf(" -> RVA=0x%llx (unknown)", (unsigned long long)rva);
                }
                printf("\n");
            }
        }

        // Fix .rela.dyn (GLOB_DAT, ABS64)
        if (relaDyn != 0 && relaDynSize > 0) {
            size_t count = relaDynSize / sizeof(Elf_Rela);
            printf("[+] Fixing %zu dynamic relocations...\n", count);

            for (size_t i = 0; i < count; i++) {
                Elf_Off relaOffset = vaToFileOffset(dump, relaDyn + i * sizeof(Elf_Rela));
                if (relaOffset == 0) continue;

                // Read from memory
                Elf_Rela memRela;
                if (!readMemory(lib.base + relaDyn + i * sizeof(Elf_Rela),
                               &memRela, sizeof(memRela))) {
                    continue;
                }

                uint32_t symIdx = ELF_R_SYM(memRela.r_info);
                uint32_t type = ELF_R_TYPE(memRela.r_info);

                // Process only interesting types
                #if defined(__aarch64__)
                if (type != R_AARCH64_GLOB_DAT && type != R_AARCH64_ABS64) {
                    continue;
                }
                #elif defined(__arm__)
                if (type != R_ARM_GLOB_DAT && type != R_ARM_ABS32) {
                    continue;
                }
                #endif

                // Read current value at target address
                Elf_Addr currentVal;
                if (!readMemory(memRela.r_offset, &currentVal, sizeof(currentVal))) {
                    continue;
                }

                if (currentVal == 0) continue;

                // Find target library
                std::string targetLib;
                Elf_Addr targetBase = 0;
                findLibraryForAddress(currentVal, targetLib, targetBase);

                std::string symName = getSymbolName(dump, symTab, strTab, symIdx);

                // Calculate RVA
                Elf_Addr rva;
                if (targetBase != 0) {
                    rva = currentVal - targetBase;
                } else {
                    rva = 0xDEADBEEF;
                }

                // Write back
                Elf_Off targetOffset = vaToFileOffset(dump, memRela.r_offset);
                if (targetOffset != 0) {
                    memcpy(dump.data() + targetOffset, &rva, sizeof(rva));
                }

                ImportInfo info;
                info.name = symName;
                info.library = targetLib;
                info.absoluteAddr = currentVal;
                info.rva = rva;
                info.gotOffset = targetOffset;
                imports_.push_back(info);

                if (!targetLib.empty()) {
                    printf("    -> %s: abs=0x%llx -> %s RVA=0x%llx\n",
                           symName.c_str(), (unsigned long long)currentVal, targetLib.c_str(), (unsigned long long)rva);
                }
            }
        }

        printf("[+] Fixed %zu imports\n", imports_.size());
        return true;
    }

    Elf_Off vaToFileOffset(const std::vector<uint8_t>& dump, Elf_Addr va) {
        Elf_Ehdr* ehdr = reinterpret_cast<Elf_Ehdr*>(const_cast<uint8_t*>(dump.data()));
        Elf_Phdr* phdrs = reinterpret_cast<Elf_Phdr*>(const_cast<uint8_t*>(dump.data()) + ehdr->e_phoff);

        for (int i = 0; i < ehdr->e_phnum; i++) {
            if (phdrs[i].p_type == PT_LOAD) {
                if (va >= phdrs[i].p_vaddr && va < phdrs[i].p_vaddr + phdrs[i].p_memsz) {
                    return va - phdrs[i].p_vaddr + phdrs[i].p_offset;
                }
            }
        }
        return 0;
    }

    std::string getSymbolName(const std::vector<uint8_t>& dump,
                            Elf_Addr symTab, Elf_Addr strTab,
                            uint32_t symIdx) {
        Elf_Off symOffset = vaToFileOffset(dump, symTab + symIdx * sizeof(Elf_Sym));
        Elf_Off strOffset = vaToFileOffset(dump, strTab);

        if (symOffset == 0 || strOffset == 0) return "";

        const Elf_Sym* sym = reinterpret_cast<const Elf_Sym*>(dump.data() + symOffset);
        const char* strTable = reinterpret_cast<const char*>(dump.data() + strOffset);

        if (sym->st_name == 0) return "";

        const char* name = strTable + sym->st_name;
        if (name >= reinterpret_cast<const char*>(dump.data()) &&
            name < reinterpret_cast<const char*>(dump.data()) + dump.size()) {
            return name;
        }
        return "";
    }

    bool readMemory(Elf_Addr addr, void* buffer, size_t size) {
        ssize_t ret = pread(memFd_, buffer, size, addr);
        return ret == (ssize_t)size;
    }

    void findLibraryForAddress(Elf_Addr addr, std::string& libName, Elf_Addr& base) {
        libName.clear();
        base = 0;

        // First check our library map
        for (const auto& [path, info] : libMap_) {
            if (addr >= info.base && addr < info.end) {
                libName = getFileName(path);
                base = info.base;
                return;
            }
        }

        // Then check all maps
        for (const auto& entry : maps_) {
            if (addr >= entry.start && addr < entry.end) {
                if (!entry.path.empty() && entry.path[0] == '/') {
                    libName = getFileName(entry.path);
                    base = entry.start;
                    return;
                }
            }
        }
    }

    std::string getFileName(const std::string& path) {
        size_t pos = path.find_last_of('/');
        return (pos != std::string::npos) ? path.substr(pos + 1) : path;
    }

    bool saveFile(const char* path, const std::vector<uint8_t>& data) {
        FILE* fp = fopen(path, "wb");
        if (!fp) return false;
        bool ok = fwrite(data.data(), 1, data.size(), fp) == data.size();
        fclose(fp);
        return ok;
    }

    bool saveImportMap(const char* path, const LibraryInfo& lib) {
        FILE* fp = fopen(path, "w");
        if (!fp) return false;

        fprintf(fp, "# Import map for %s\n", lib.path.c_str());
        fprintf(fp, "# Base: 0x%llx, Size: 0x%zx\n", (unsigned long long)lib.base, lib.size);
        fprintf(fp, "# Symbol | Absolute Address | RVA | Target Library\n");
        fprintf(fp, "# ----------------------------------------------------------------------------\n");

        for (const auto& imp : imports_) {
            const char* libName = imp.library.empty() ? "UNKNOWN" : imp.library.c_str();
            fprintf(fp, "%s | 0x%016llx | 0x%016llx | %s\n",
                    imp.name.c_str(), (unsigned long long)imp.absoluteAddr, (unsigned long long)imp.rva, libName);
        }

        fclose(fp);
        return true;
    }

    bool endsWith(const std::string& str, const std::string& suffix) {
        if (str.size() < suffix.size()) return false;
        return str.compare(str.size() - suffix.size(), suffix.size(), suffix) == 0;
    }
};

void printUsage(const char* prog) {
    fprintf(stderr, "Usage: %s <package_name> [output_directory]\n", prog);
    fprintf(stderr, "Example: %s com.example.game /data/local/tmp\n", prog);
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printUsage(argv[0]);
        return 1;
    }

    const char* packageName = argv[1];
    const char* outputDir = (argc >= 3) ? argv[2] : "/data/local/tmp";

    DumperFix dumper;
    if (!dumper.init(packageName)) {
        return 1;
    }

    dumper.listLibraries();

    printf("\nChoose library (1-%zu): ", dumper.getLibCount());
    fflush(stdout);

    size_t choice;
    if (scanf("%zu", &choice) != 1) {
        fprintf(stderr, "[-] Invalid input\n");
        return 1;
    }

    if (!dumper.processLibrary(choice, outputDir)) {
        return 1;
    }

    return 0;
}
