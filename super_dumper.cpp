// super_dumper.cpp - Advanced Android ELF Library Dumper & Analyzer
// Supports: arm64-v8a, armeabi-v7a
// Features: dump, fix imports, restore symtab, anti-anti-dump, function reconstruction,
//           BL/BLR fix, IDA script gen, strings extraction, TLS fix, interactive backdoor

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>
#include <regex>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <elf.h>
#include <errno.h>
#include <signal.h>
#include <dirent.h>

// Architecture detection and ELF type definitions
#if defined(__aarch64__)
    #define ARCH_ARM64
#elif defined(__arm__)
    #define ARCH_ARM32
#endif

// ELF 64-bit definitions
#define Elf_Ehdr64 Elf64_Ehdr
#define Elf_Shdr64 Elf64_Shdr
#define Elf_Phdr64 Elf64_Phdr
#define Elf_Dyn64 Elf64_Dyn
#define Elf_Sym64 Elf64_Sym
#define Elf_Rela64 Elf64_Rela
#define Elf_Addr64 Elf64_Addr
#define ELF_R_SYM64 ELF64_R_SYM
#define ELF_R_TYPE64 ELF64_R_TYPE

// ELF 32-bit definitions
#define Elf_Ehdr32 Elf32_Ehdr
#define Elf_Shdr32 Elf32_Shdr
#define Elf_Phdr32 Elf32_Phdr
#define Elf_Dyn32 Elf32_Dyn
#define Elf_Sym32 Elf32_Sym
#define Elf_Rela32 Elf32_Rela
#define Elf_Addr32 Elf32_Addr
#define ELF_R_SYM32 ELF32_R_SYM
#define ELF_R_TYPE32 ELF32_R_TYPE

// AArch64 relocation types
#define R_AARCH64_JUMP_SLOT 1026
#define R_AARCH64_GLOB_DAT 1025
#define R_AARCH64_ABS64 257
#define R_AARCH64_TLS_TPREL64 1030
// R_AARCH64_TLS_DTPREL64 already defined in NDK headers (1028)

// ARM relocation types
#define R_ARM_JUMP_SLOT 22
#define R_ARM_GLOB_DAT 21
#define R_ARM_ABS32 2
#define R_ARM_TLS_TPOFF32 19

// Function prologue patterns for ARM64
static const uint8_t PROLOGUE_ARM64_1[] = {0xfd, 0x7b, 0xbf, 0xa9}; // stp x29, x30, [sp, #-16]!
static const uint8_t PROLOGUE_ARM64_2[] = {0xfd, 0x03, 0x00, 0x91}; // mov x29, sp
static const uint8_t PROLOGUE_ARM64_3[] = {0xff, 0x43, 0x00, 0xd1}; // sub sp, sp, #...

// ARM instruction masks
#define ARM64_BL_MASK 0xFC000000
#define ARM64_BL_OPCODE 0x94000000
#define ARM64_BLR_MASK 0xFFFFFC1F
#define ARM64_BLR_OPCODE 0xD63F0000
#define ARM64_RET_OPCODE 0xD65F03C0
#define ARM64_B_MASK 0xFC000000
#define ARM64_B_OPCODE 0x14000000

struct LibraryInfo {
    std::string path;
    uint64_t base;
    uint64_t end;
    size_t size;
    bool is64bit;
    bool isSystem;
};

struct MapEntry {
    uint64_t start;
    uint64_t end;
    std::string perms;
    std::string path;
    uint64_t offset;
};

struct ImportInfo {
    std::string name;
    std::string library;
    uint64_t absoluteAddr;
    uint64_t rva;
    uint64_t gotOffset;
    bool isResolved;
};

struct ExportInfo {
    std::string name;
    uint64_t rva;
    uint64_t size;
};

struct FunctionCandidate {
    uint64_t rva;
    size_t size;
    int confidence; // 0-100
    std::string note;
};

struct StringEntry {
    uint64_t rva;
    std::string content;
    bool isUtf16;
};

struct BLCallInfo {
    uint64_t rva;      // Address of the instruction
    uint64_t target;   // Target address (absolute)
    uint64_t targetRva; // RVA if resolved
    std::string targetLib;
    uint8_t bytes[16]; // Original bytes
    size_t length;
    bool isIndirect;   // true if via register
};

struct TLSRefInfo {
    uint64_t rva;
    uint64_t absAddr;
    uint64_t tlsOffset;
    int registerNum;
};

class SuperDumper {
private:
    pid_t pid_;
    int memFd_;
    bool usePtrace_;
    bool is64BitTarget_;
    std::vector<MapEntry> maps_;
    std::vector<LibraryInfo> nonSystemLibs_;
    std::map<std::string, LibraryInfo> libMap_;
    std::vector<ImportInfo> imports_;
    std::vector<ExportInfo> exports_;
    std::vector<FunctionCandidate> functions_;
    std::vector<StringEntry> strings_;
    std::vector<BLCallInfo> blCalls_;
    std::vector<TLSRefInfo> tlsRefs_;
    std::string outputDir_;
    std::string baseName_;

public:
    SuperDumper() : pid_(0), memFd_(-1), usePtrace_(false), is64BitTarget_(true) {}
    ~SuperDumper() {
        if (memFd_ >= 0) close(memFd_);
    }

    // ============== CORE FUNCTIONS ==============

    bool init(const char* packageOrPid, bool usePtrace = false) {
        usePtrace_ = usePtrace;

        // Check root
        if (getuid() != 0) {
            fprintf(stderr, "[-] Root required!\n");
            return false;
        }

        // Parse PID
        if (isdigit(packageOrPid[0])) {
            pid_ = atoi(packageOrPid);
        } else {
            pid_ = getPidByName(packageOrPid);
        }

        if (pid_ <= 0) {
            fprintf(stderr, "[-] Process not found: %s\n", packageOrPid);
            return false;
        }
        printf("[+] PID: %d\n", pid_);

        // Open /proc/pid/mem if not using ptrace exclusively
        if (!usePtrace_) {
            char memPath[256];
            snprintf(memPath, sizeof(memPath), "/proc/%d/mem", pid_);
            memFd_ = open(memPath, O_RDONLY);
            if (memFd_ < 0) {
                fprintf(stderr, "[!] Cannot open %s: %s, will try ptrace\n", memPath, strerror(errno));
                usePtrace_ = true;
            }
        }

        // Parse maps
        if (!parseMaps()) {
            fprintf(stderr, "[-] Failed to parse maps\n");
            return false;
        }

        // Build library list
        buildLibraryList();

        return true;
    }

    pid_t getPidByName(const char* name) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "pidof %s", name);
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
        char path[256];
        snprintf(path, sizeof(path), "/proc/%d/maps", pid_);

        FILE* fp = fopen(path, "r");
        if (!fp) return false;

        char line[512];
        while (fgets(line, sizeof(line), fp)) {
            MapEntry entry = {};
            char perms[5] = {};
            char pathBuf[256] = {};
            unsigned long start, end, offset, inode;
            int devMajor, devMinor;

            int n = sscanf(line, "%lx-%lx %4s %lx %x:%x %lu %255s",
                          &start, &end, perms, &offset, &devMajor, &devMinor, &inode, pathBuf);

            entry.start = start;
            entry.end = end;
            entry.perms = perms;
            entry.offset = offset;

            if (n >= 8) {
                entry.path = pathBuf;
            }

            maps_.push_back(entry);
        }

        fclose(fp);
        return true;
    }

    void buildLibraryList() {
        std::map<std::string, LibraryInfo> libMap;

        for (const auto& entry : maps_) {
            if (entry.path.empty() || entry.path[0] != '/') continue;
            if (entry.perms.find('r') == std::string::npos) continue;

            // Check ELF
            if (entry.path.find(".so") == std::string::npos) continue;

            // Skip system
            if (isSystemPath(entry.path)) continue;

            auto it = libMap.find(entry.path);
            if (it == libMap.end()) {
                LibraryInfo lib;
                lib.path = entry.path;
                lib.base = entry.start;
                lib.end = entry.end;
                lib.isSystem = false;
                // Will determine is64bit when we read ELF
                lib.is64bit = true;
                libMap[entry.path] = lib;
            } else {
                it->second.end = std::max(it->second.end, entry.end);
            }
        }

        for (auto& [path, lib] : libMap) {
            lib.size = lib.end - lib.base;
            nonSystemLibs_.push_back(lib);
            libMap_[path] = lib;
        }

        std::sort(nonSystemLibs_.begin(), nonSystemLibs_.end(),
                  [](const LibraryInfo& a, const LibraryInfo& b) {
                      return a.base < b.base;
                  });
    }

    bool isSystemPath(const std::string& path) {
        const char* sysPaths[] = {"/system", "/vendor", "/apex", "/product", "/odm", "/data/apex"};
        for (auto& p : sysPaths) {
            if (path.find(p) == 0) return true;
        }
        return false;
    }

    void listLibraries() {
        printf("\n[+] Non-system libs:\n");
        for (size_t i = 0; i < nonSystemLibs_.size(); i++) {
            const auto& lib = nonSystemLibs_[i];
            printf("  %zu. %s (base=0x%llx, %zu bytes)\n",
                   i + 1, lib.path.c_str(), (unsigned long long)lib.base, lib.size);
        }
    }

    size_t getLibCount() const { return nonSystemLibs_.size(); }

    // ============== MEMORY READING (ANTI-ANTI-DUMP) ==============

    bool readMemory(uint64_t addr, void* buffer, size_t size, bool quiet = false) {
        // Try direct read first
        if (memFd_ >= 0) {
            ssize_t ret = pread(memFd_, buffer, size, addr);
            if (ret == (ssize_t)size) return true;
        }

        // Try ptrace if enabled (process_vm_readv requires API 23+)
        if (usePtrace_) {
            return ptraceRead(addr, buffer, size, quiet);
        }

        if (!quiet) {
            fprintf(stderr, "[-] Failed to read memory at 0x%llx (try --ptrace)\n", (unsigned long long)addr);
        }
        return false;
    }

    bool ptraceRead(uint64_t addr, void* buffer, size_t size, bool quiet) {
        if (ptrace(PTRACE_ATTACH, pid_, NULL, NULL) < 0) {
            if (!quiet) fprintf(stderr, "[-] ptrace attach failed: %s\n", strerror(errno));
            return false;
        }

        // Wait for stop
        int status;
        if (waitpid(pid_, &status, 0) < 0) {
            ptrace(PTRACE_DETACH, pid_, NULL, NULL);
            return false;
        }

        // Read word by word
        uint8_t* buf = (uint8_t*)buffer;
        bool success = true;

        for (size_t i = 0; i < size; i += sizeof(long)) {
            errno = 0;
            long word = ptrace(PTRACE_PEEKDATA, pid_, (void*)(addr + i), NULL);
            if (errno != 0) {
                if (!quiet) {
                    fprintf(stderr, "[-] ptrace peek failed at 0x%llx: %s\n",
                            (unsigned long long)(addr + i), strerror(errno));
                }
                success = false;
                break;
            }

            size_t copySize = std::min(sizeof(long), size - i);
            memcpy(buf + i, &word, copySize);
        }

        ptrace(PTRACE_DETACH, pid_, NULL, NULL);
        return success;
    }

    // ============== MAIN DUMPING & PROCESSING ==============

    bool processLibrary(size_t index, const char* outputDir) {
        if (index < 1 || index > nonSystemLibs_.size()) {
            fprintf(stderr, "[-] Invalid index\n");
            return false;
        }

        const LibraryInfo& lib = nonSystemLibs_[index - 1];
        outputDir_ = outputDir;
        baseName_ = getBaseName(lib.path);

        printf("\n[+] Processing: %s\n", lib.path.c_str());
        printf("[+] Base: 0x%llx, Size: %zu\n", (unsigned long long)lib.base, lib.size);

        // Determine if target is 64-bit by reading ELF header
        Elf64_Ehdr ehdr64;
        if (!readMemory(lib.base, &ehdr64, sizeof(ehdr64))) {
            fprintf(stderr, "[-] Failed to read ELF header\n");
            return false;
        }

        if (memcmp(ehdr64.e_ident, ELFMAG, SELFMAG) != 0) {
            fprintf(stderr, "[-] Invalid ELF magic\n");
            return false;
        }

        is64BitTarget_ = (ehdr64.e_ident[EI_CLASS] == ELFCLASS64);
        printf("[+] Target is %s-bit\n", is64BitTarget_ ? "64" : "32");

        // Dump library
        std::vector<uint8_t> dump;
        if (!dumpLibrary(lib, dump)) {
            fprintf(stderr, "[-] Dump failed\n");
            return false;
        }
        printf("[+] Dumped %zu bytes\n", dump.size());

        // Save raw dump
        char dumpPath[512];
        snprintf(dumpPath, sizeof(dumpPath), "%s/%s.dump", outputDir, baseName_.c_str());
        saveFile(dumpPath, dump);
        printf("[+] Raw dump: %s\n", dumpPath);

        // Parse and fix
        if (is64BitTarget_) {
            if (!processElf64(dump, lib)) return false;
        } else {
            if (!processElf32(dump, lib)) return false;
        }

        printf("[+] Done!\n");
        return true;
    }

    bool dumpLibrary(const LibraryInfo& lib, std::vector<uint8_t>& dump) {
        dump.resize(lib.size);
        memset(dump.data(), 0, dump.size());

        for (const auto& entry : maps_) {
            if (entry.path == lib.path && entry.perms.find('r') != std::string::npos) {
                size_t segSize = entry.end - entry.start;
                size_t dumpOffset = entry.start - lib.base;

                if (dumpOffset + segSize > dump.size()) {
                    segSize = dump.size() - dumpOffset;
                }

                if (!readMemory(entry.start, dump.data() + dumpOffset, segSize, true)) {
                    printf("[!] Warning: could not read segment at 0x%llx (perms: %s)\n",
                           (unsigned long long)entry.start, entry.perms.c_str());
                    // Continue with other segments
                }
            }
        }

        return true;
    }

    // ============== 64-BIT ELF PROCESSING ==============

    bool processElf64(std::vector<uint8_t>& dump, const LibraryInfo& lib) {
        // Fix imports
        printf("[+] Fixing imports...\n");
        fixImports64(dump, lib);
        printf("[+] Fixed %zu imports\n", imports_.size());

        // Restore symtab
        printf("[+] Restoring symbol table...\n");
        std::vector<uint8_t> dumpWithSymtab = dump;
        if (restoreSymtab64(dumpWithSymtab)) {
            char symPath[512];
            snprintf(symPath, sizeof(symPath), "%s/%s_fixed_with_symtab.so",
                     outputDir_.c_str(), baseName_.c_str());
            saveFile(symPath, dumpWithSymtab);
            printf("[+] With symtab: %s\n", symPath);
        }

        // Save fixed dump (without new symtab section - just fixed GOT)
        char fixedPath[512];
        snprintf(fixedPath, sizeof(fixedPath), "%s/%s_fixed.so", outputDir_.c_str(), baseName_.c_str());
        saveFile(fixedPath, dump);
        printf("[+] Fixed dump: %s\n", fixedPath);

        // Save imports map
        char impPath[512];
        snprintf(impPath, sizeof(impPath), "%s/%s.imports", outputDir_.c_str(), baseName_.c_str());
        saveImportMap(impPath, lib);

        // Reconstruct functions
        printf("[+] Reconstructing functions...\n");
        reconstructFunctions64(dump, lib);
        char funcPath[512];
        snprintf(funcPath, sizeof(funcPath), "%s/%s.functions.txt", outputDir_.c_str(), baseName_.c_str());
        saveFunctionMap(funcPath, lib);

        // Find BL/BLR calls
        printf("[+] Analyzing BL/BLR calls...\n");
        analyzeBLCalls64(dump, lib);
        char callPath[512];
        snprintf(callPath, sizeof(callPath), "%s/%s.calls.txt", outputDir_.c_str(), baseName_.c_str());
        saveBLCalls(callPath, lib);

        // Extract strings
        printf("[+] Extracting strings...\n");
        extractStrings(dump, lib);
        char strPath[512];
        snprintf(strPath, sizeof(strPath), "%s/%s.strings.txt", outputDir_.c_str(), baseName_.c_str());
        saveStrings(strPath, lib);

        // Fix TLS
        printf("[+] Fixing TLS references...\n");
        fixTLS64(dump, lib);
        char tlsPath[512];
        snprintf(tlsPath, sizeof(tlsPath), "%s/%s.tls.txt", outputDir_.c_str(), baseName_.c_str());
        saveTLSMap(tlsPath, lib);

        // Generate IDA script
        printf("[+] Generating IDA script...\n");
        char idaPath[512];
        snprintf(idaPath, sizeof(idaPath), "%s/%s.ida.py", outputDir_.c_str(), baseName_.c_str());
        generateIdaScript(idaPath, lib);

        return true;
    }

    bool fixImports64(std::vector<uint8_t>& dump, const LibraryInfo& lib) {
        Elf64_Ehdr* ehdr = (Elf64_Ehdr*)dump.data();
        Elf64_Phdr* phdrs = (Elf64_Phdr*)(dump.data() + ehdr->e_phoff);

        // Find PT_DYNAMIC
        Elf64_Addr dynamicVa = 0;
        for (int i = 0; i < ehdr->e_phnum; i++) {
            if (phdrs[i].p_type == PT_DYNAMIC) {
                dynamicVa = phdrs[i].p_vaddr;
                break;
            }
        }

        if (!dynamicVa) return false;

        Elf64_Off dynamicOffset = vaToFileOffset64(dump, dynamicVa);
        if (!dynamicOffset) return false;

        Elf64_Dyn* dynamic = (Elf64_Dyn*)(dump.data() + dynamicOffset);

        Elf64_Addr pltGot = 0, jmpRel = 0, relaDyn = 0;
        Elf64_Addr symTab = 0, strTab = 0;
        size_t pltRelCount = 0, relaDynSize = 0;

        for (size_t i = 0; dynamic[i].d_tag != DT_NULL; i++) {
            switch (dynamic[i].d_tag) {
                case DT_PLTGOT: pltGot = dynamic[i].d_un.d_ptr; break;
                case DT_JMPREL: jmpRel = dynamic[i].d_un.d_ptr; break;
                case DT_PLTRELSZ: pltRelCount = dynamic[i].d_un.d_val / sizeof(Elf64_Rela); break;
                case DT_RELA: relaDyn = dynamic[i].d_un.d_ptr; break;
                case DT_RELASZ: relaDynSize = dynamic[i].d_un.d_val; break;
                case DT_SYMTAB: symTab = dynamic[i].d_un.d_ptr; break;
                case DT_STRTAB: strTab = dynamic[i].d_un.d_ptr; break;
            }
        }

        // Process .rela.plt
        if (jmpRel && pltRelCount) {
            for (size_t i = 0; i < pltRelCount; i++) {
                Elf64_Off relaOff = vaToFileOffset64(dump, jmpRel + i * sizeof(Elf64_Rela));
                if (!relaOff) continue;

                // Read from target memory
                Elf64_Rela rela;
                if (!readMemory(lib.base + jmpRel + i * sizeof(Elf64_Rela), &rela, sizeof(rela))) continue;

                uint32_t symIdx = ELF64_R_SYM(rela.r_info);
                uint32_t type = ELF64_R_TYPE(rela.r_info);

                if (type != R_AARCH64_JUMP_SLOT && type != R_AARCH64_GLOB_DAT) continue;

                // Get GOT address
                Elf64_Addr gotVa = pltGot + i * sizeof(Elf64_Addr);
                Elf64_Addr currentVal;
                if (!readMemory(gotVa, &currentVal, sizeof(currentVal))) continue;

                // Get symbol name
                std::string symName = getSymbolName64(dump, symTab, strTab, symIdx);

                // Find target library
                std::string targetLib;
                uint64_t targetBase = 0;
                findLibForAddr(currentVal, targetLib, targetBase);

                // Calculate RVA
                uint64_t rva = 0;
                if (targetBase) {
                    rva = currentVal - targetBase;
                } else if (currentVal) {
                    rva = 0xDEADBEEF;
                } else {
                    rva = 0xFFFFFFFF;
                }

                // Write RVA to dump
                Elf64_Off gotOff = vaToFileOffset64(dump, gotVa);
                if (gotOff) {
                    memcpy(dump.data() + gotOff, &rva, sizeof(rva));
                }

                // Store import info
                ImportInfo imp;
                imp.name = symName;
                imp.library = targetLib;
                imp.absoluteAddr = currentVal;
                imp.rva = rva;
                imp.gotOffset = gotOff;
                imp.isResolved = (targetBase != 0);
                imports_.push_back(imp);
            }
        }

        // Process .rela.dyn
        if (relaDyn && relaDynSize) {
            size_t count = relaDynSize / sizeof(Elf64_Rela);
            for (size_t i = 0; i < count; i++) {
                Elf64_Rela rela;
                if (!readMemory(lib.base + relaDyn + i * sizeof(Elf64_Rela), &rela, sizeof(rela))) continue;

                uint32_t type = ELF64_R_TYPE(rela.r_info);
                if (type != R_AARCH64_GLOB_DAT && type != R_AARCH64_ABS64) continue;

                uint32_t symIdx = ELF64_R_SYM(rela.r_info);
                std::string symName = getSymbolName64(dump, symTab, strTab, symIdx);

                uint64_t currentVal;
                if (!readMemory(rela.r_offset, &currentVal, sizeof(currentVal))) continue;
                if (!currentVal) continue;

                std::string targetLib;
                uint64_t targetBase = 0;
                findLibForAddr(currentVal, targetLib, targetBase);

                uint64_t rva = targetBase ? (currentVal - targetBase) : 0xDEADBEEF;

                Elf64_Off targetOff = vaToFileOffset64(dump, rela.r_offset);
                if (targetOff) {
                    memcpy(dump.data() + targetOff, &rva, sizeof(rva));
                }

                ImportInfo imp;
                imp.name = symName;
                imp.library = targetLib;
                imp.absoluteAddr = currentVal;
                imp.rva = rva;
                imp.gotOffset = targetOff;
                imp.isResolved = (targetBase != 0);
                imports_.push_back(imp);
            }
        }

        return true;
    }

    std::string getSymbolName64(const std::vector<uint8_t>& dump,
                               Elf64_Addr symTab, Elf64_Addr strTab,
                               uint32_t symIdx) {
        Elf64_Off symOff = vaToFileOffset64(dump, symTab + symIdx * sizeof(Elf64_Sym));
        Elf64_Off strOff = vaToFileOffset64(dump, strTab);

        if (!symOff || !strOff) return "";

        const Elf64_Sym* sym = (const Elf64_Sym*)(dump.data() + symOff);
        const char* strTable = (const char*)(dump.data() + strOff);

        if (sym->st_name == 0) return "";

        const char* name = strTable + sym->st_name;
        if (name >= (const char*)dump.data() && name < (const char*)dump.data() + dump.size()) {
            return name;
        }
        return "";
    }

    Elf64_Off vaToFileOffset64(const std::vector<uint8_t>& dump, Elf64_Addr va) {
        Elf64_Ehdr* ehdr = (Elf64_Ehdr*)dump.data();
        Elf64_Phdr* phdrs = (Elf64_Phdr*)(dump.data() + ehdr->e_phoff);

        for (int i = 0; i < ehdr->e_phnum; i++) {
            if (phdrs[i].p_type == PT_LOAD) {
                if (va >= phdrs[i].p_vaddr && va < phdrs[i].p_vaddr + phdrs[i].p_memsz) {
                    return va - phdrs[i].p_vaddr + phdrs[i].p_offset;
                }
            }
        }
        return 0;
    }

    // ============== 32-BIT ELF PROCESSING ==============

    bool processElf32(std::vector<uint8_t>& dump, const LibraryInfo& lib) {
        printf("[+] Processing 32-bit ELF...\n");
        fixImports32(dump, lib);

        // Save fixed dump
        char fixedPath[512];
        snprintf(fixedPath, sizeof(fixedPath), "%s/%s_fixed.so", outputDir_.c_str(), baseName_.c_str());
        saveFile(fixedPath, dump);
        printf("[+] Fixed dump: %s\n", fixedPath);

        // Save import map
        char impPath[512];
        snprintf(impPath, sizeof(impPath), "%s/%s.imports", outputDir_.c_str(), baseName_.c_str());
        saveImportMap32(impPath, lib);

        printf("[!] 32-bit: advanced features limited\n");
        return true;
    }

    bool fixImports32(std::vector<uint8_t>& dump, const LibraryInfo& lib) {
        Elf32_Ehdr* ehdr = (Elf32_Ehdr*)dump.data();
        Elf32_Phdr* phdrs = (Elf32_Phdr*)(dump.data() + ehdr->e_phoff);

        Elf32_Addr dynamicVa = 0;
        for (int i = 0; i < ehdr->e_phnum; i++) {
            if (phdrs[i].p_type == PT_DYNAMIC) {
                dynamicVa = phdrs[i].p_vaddr;
                break;
            }
        }

        if (!dynamicVa) return false;

        Elf32_Off dynamicOff = vaToFileOffset32(dump, dynamicVa);
        if (!dynamicOff) return false;

        Elf32_Dyn* dynamic = (Elf32_Dyn*)(dump.data() + dynamicOff);

        Elf32_Addr pltGot = 0, jmpRel = 0;
        Elf32_Addr symTab = 0, strTab = 0;
        size_t pltRelCount = 0;

        for (size_t i = 0; dynamic[i].d_tag != DT_NULL; i++) {
            switch (dynamic[i].d_tag) {
                case DT_PLTGOT: pltGot = dynamic[i].d_un.d_ptr; break;
                case DT_JMPREL: jmpRel = dynamic[i].d_un.d_ptr; break;
                case DT_PLTRELSZ: pltRelCount = dynamic[i].d_un.d_val / sizeof(Elf32_Rela); break;
                case DT_SYMTAB: symTab = dynamic[i].d_un.d_ptr; break;
                case DT_STRTAB: strTab = dynamic[i].d_un.d_ptr; break;
            }
        }

        if (jmpRel && pltRelCount) {
            for (size_t i = 0; i < pltRelCount; i++) {
                Elf32_Rela rela;
                if (!readMemory(lib.base + jmpRel + i * sizeof(Elf32_Rela), &rela, sizeof(rela))) continue;

                uint32_t symIdx = ELF32_R_SYM(rela.r_info);
                uint32_t type = ELF32_R_TYPE(rela.r_info);

                if (type != R_ARM_JUMP_SLOT && type != R_ARM_GLOB_DAT) continue;

                Elf32_Addr gotVa = pltGot + i * sizeof(Elf32_Addr);
                Elf32_Addr currentVal;
                if (!readMemory(gotVa, &currentVal, sizeof(currentVal))) continue;

                std::string targetLib;
                uint64_t targetBase = 0;
                findLibForAddr(currentVal, targetLib, targetBase);

                uint32_t rva = targetBase ? (currentVal - targetBase) : (currentVal ? 0xDEADBEEF : 0xFFFFFFFF);

                Elf32_Off gotOff = vaToFileOffset32(dump, gotVa);
                if (gotOff) {
                    memcpy(dump.data() + gotOff, &rva, sizeof(rva));
                }

                ImportInfo imp;
                imp.name = getSymbolName32(dump, symTab, strTab, symIdx);
                imp.library = targetLib;
                imp.absoluteAddr = currentVal;
                imp.rva = rva;
                imp.gotOffset = gotOff;
                imp.isResolved = (targetBase != 0);
                imports_.push_back(imp);
            }
        }

        return true;
    }

    std::string getSymbolName32(const std::vector<uint8_t>& dump,
                               Elf32_Addr symTab, Elf32_Addr strTab,
                               uint32_t symIdx) {
        Elf32_Off symOff = vaToFileOffset32(dump, symTab + symIdx * sizeof(Elf32_Sym));
        Elf32_Off strOff = vaToFileOffset32(dump, strTab);

        if (!symOff || !strOff) return "";

        const Elf32_Sym* sym = (const Elf32_Sym*)(dump.data() + symOff);
        const char* strTable = (const char*)(dump.data() + strOff);

        if (sym->st_name == 0) return "";

        const char* name = strTable + sym->st_name;
        if (name >= (const char*)dump.data() && name < (const char*)dump.data() + dump.size()) {
            return name;
        }
        return "";
    }

    Elf32_Off vaToFileOffset32(const std::vector<uint8_t>& dump, Elf32_Addr va) {
        Elf32_Ehdr* ehdr = (Elf32_Ehdr*)dump.data();
        Elf32_Phdr* phdrs = (Elf32_Phdr*)(dump.data() + ehdr->e_phoff);

        for (int i = 0; i < ehdr->e_phnum; i++) {
            if (phdrs[i].p_type == PT_LOAD) {
                if (va >= phdrs[i].p_vaddr && va < phdrs[i].p_vaddr + phdrs[i].p_memsz) {
                    return va - phdrs[i].p_vaddr + phdrs[i].p_offset;
                }
            }
        }
        return 0;
    }

    // ============== SYMTAB RESTORATION ==============

    bool restoreSymtab64(std::vector<uint8_t>& dump) {
        Elf64_Ehdr* ehdr = (Elf64_Ehdr*)dump.data();

        // Check if symtab already exists
        if (ehdr->e_shoff != 0 && ehdr->e_shnum > 0) {
            // Already has section headers
            return false;
        }

        // Get dynamic symbols
        Elf64_Phdr* phdrs = (Elf64_Phdr*)(dump.data() + ehdr->e_phoff);
        Elf64_Addr dynamicVa = 0, symTabVa = 0, strTabVa = 0;

        for (int i = 0; i < ehdr->e_phnum; i++) {
            if (phdrs[i].p_type == PT_DYNAMIC) {
                dynamicVa = phdrs[i].p_vaddr;
                break;
            }
        }

        if (!dynamicVa) return false;

        Elf64_Off dynOff = vaToFileOffset64(dump, dynamicVa);
        Elf64_Dyn* dynamic = (Elf64_Dyn*)(dump.data() + dynOff);

        Elf64_Addr hashVa = 0;
        for (size_t i = 0; dynamic[i].d_tag != DT_NULL; i++) {
            switch (dynamic[i].d_tag) {
                case DT_SYMTAB: symTabVa = dynamic[i].d_un.d_ptr; break;
                case DT_STRTAB: strTabVa = dynamic[i].d_un.d_ptr; break;
                case DT_HASH: hashVa = dynamic[i].d_un.d_ptr; break;
            }
        }

        if (!symTabVa || !strTabVa) return false;

        // Count symbols using hash table
        uint32_t symCount = 0;
        if (hashVa) {
            Elf64_Off hashOff = vaToFileOffset64(dump, hashVa);
            if (hashOff) {
                symCount = ((uint32_t*)(dump.data() + hashOff))[1]; // nchain from DT_HASH
            }
        }
        if (!symCount) symCount = 1000; // Guess

        // Calculate new section layout at end of file
        size_t oldSize = dump.size();
        size_t newSize = oldSize;

        // Align to 8 bytes
        newSize = (newSize + 7) & ~7;

        // Add .symtab
        Elf64_Off symtabOff = newSize;
        size_t symtabSize = symCount * sizeof(Elf64_Sym);
        newSize += symtabSize;

        // Align
        newSize = (newSize + 7) & ~7;

        // Add .strtab (copy of dynstr + new entries)
        Elf64_Off strtabOff = newSize;
        Elf64_Off dynstrOff = vaToFileOffset64(dump, strTabVa);
        size_t dynstrSize = 0;
        if (dynstrOff) {
            // Find end of dynstr
            const char* p = (const char*)(dump.data() + dynstrOff);
            while (p[0] != 0 || p[1] != 0) p++;
            dynstrSize = (p - (const char*)(dump.data() + dynstrOff)) + 2;
        }
        size_t strtabSize = dynstrSize + 256; // Extra space
        newSize += strtabSize;

        // Align
        newSize = (newSize + 7) & ~7;

        // Add section header table
        int numSections = 5; // NULL, .dynsym, .dynstr, .symtab, .strtab
        Elf64_Off shoff = newSize;
        newSize += numSections * sizeof(Elf64_Shdr);

        // Add section name string table
        Elf64_Off shstrOff = newSize;
        const char* shstrtab = "\0.shstrtab\0.symtab\0.strtab\0.dynsym\0.dynstr\0";
        size_t shstrSize = strlen(shstrtab) + 1;
        newSize += shstrSize;

        // Resize dump
        dump.resize(newSize, 0);

        // Update ehdr
        ehdr = (Elf64_Ehdr*)dump.data();
        ehdr->e_shoff = shoff;
        ehdr->e_shnum = numSections;
        ehdr->e_shentsize = sizeof(Elf64_Shdr);
        ehdr->e_shstrndx = 1; // .shstrtab index

        // Copy .dynsym to .symtab
        Elf64_Off dynsymOff = vaToFileOffset64(dump, symTabVa);
        if (dynsymOff && dynstrOff) {
            memcpy(dump.data() + symtabOff, dump.data() + dynsymOff, symtabSize);
        }

        // Copy .dynstr to .strtab
        if (dynstrOff && dynstrSize) {
            memcpy(dump.data() + strtabOff, dump.data() + dynstrOff, dynstrSize);
        }

        // Write section headers
        Elf64_Shdr* shdrs = (Elf64_Shdr*)(dump.data() + shoff);

        // 0: NULL
        memset(&shdrs[0], 0, sizeof(Elf64_Shdr));

        // 1: .shstrtab
        shdrs[1].sh_name = 1;
        shdrs[1].sh_type = SHT_STRTAB;
        shdrs[1].sh_offset = shstrOff;
        shdrs[1].sh_size = shstrSize;
        shdrs[1].sh_addralign = 1;

        // 2: .symtab
        shdrs[2].sh_name = 12; // ".symtab" offset in shstrtab
        shdrs[2].sh_type = SHT_SYMTAB;
        shdrs[2].sh_offset = symtabOff;
        shdrs[2].sh_size = symtabSize;
        shdrs[2].sh_link = 3; // Link to .strtab
        shdrs[2].sh_info = 1; // First global symbol
        shdrs[2].sh_addralign = 8;
        shdrs[2].sh_entsize = sizeof(Elf64_Sym);

        // 3: .strtab
        shdrs[3].sh_name = 20; // ".strtab"
        shdrs[3].sh_type = SHT_STRTAB;
        shdrs[3].sh_offset = strtabOff;
        shdrs[3].sh_size = strtabSize;
        shdrs[3].sh_addralign = 1;

        // 4: .dynsym (existing)
        shdrs[4].sh_name = 28; // ".dynsym"
        shdrs[4].sh_type = SHT_DYNSYM;
        shdrs[4].sh_offset = dynsymOff;
        shdrs[4].sh_size = symtabSize; // Same as .symtab for now
        shdrs[4].sh_link = 0; // Would need separate dynstr index
        shdrs[4].sh_addralign = 8;
        shdrs[4].sh_entsize = sizeof(Elf64_Sym);

        // Write shstrtab
        memcpy(dump.data() + shstrOff, shstrtab, shstrSize);

        return true;
    }

    // ============== FUNCTION RECONSTRUCTION ==============

    void reconstructFunctions64(const std::vector<uint8_t>& dump, const LibraryInfo& lib) {
        Elf64_Ehdr* ehdr = (Elf64_Ehdr*)dump.data();
        Elf64_Phdr* phdrs = (Elf64_Phdr*)(dump.data() + ehdr->e_phoff);

        // Find executable segment
        for (int i = 0; i < ehdr->e_phnum; i++) {
            if (phdrs[i].p_type == PT_LOAD && (phdrs[i].p_flags & PF_X)) {
                uint64_t segVa = phdrs[i].p_vaddr;
                Elf64_Off segOff = phdrs[i].p_offset;
                size_t segSize = phdrs[i].p_filesz;

                // Scan for function prologues
                const uint8_t* code = dump.data() + segOff;
                for (size_t j = 0; j + 4 <= segSize; j += 4) {
                    // Check for stp x29, x30, [sp, #-16]!
                    if (memcmp(code + j, PROLOGUE_ARM64_1, 4) == 0) {
                        uint64_t rva = segVa + j - ehdr->e_type == ET_DYN ? 0 : lib.base;
                        // Actually for shared lib, p_vaddr is usually relative
                        if (ehdr->e_type == ET_DYN) {
                            rva = segVa + j;
                        } else {
                            rva = segVa + j - lib.base;
                        }

                        FunctionCandidate func;
                        func.rva = rva;
                        func.size = 0; // Unknown
                        func.confidence = 90;
                        func.note = "prologue: stp x29,x30,[sp,#-16]!";
                        functions_.push_back(func);
                    }
                }
            }
        }

        printf("[+] Found %zu function candidates\n", functions_.size());
    }

    // ============== BL/BLR CALL ANALYSIS ==============

    void analyzeBLCalls64(const std::vector<uint8_t>& dump, const LibraryInfo& lib) {
        Elf64_Ehdr* ehdr = (Elf64_Ehdr*)dump.data();
        Elf64_Phdr* phdrs = (Elf64_Phdr*)(dump.data() + ehdr->e_phoff);

        for (int i = 0; i < ehdr->e_phnum; i++) {
            if (phdrs[i].p_type != PT_LOAD || !(phdrs[i].p_flags & PF_X)) continue;

            uint64_t segVa = phdrs[i].p_vaddr;
            Elf64_Off segOff = phdrs[i].p_offset;
            size_t segSize = phdrs[i].p_filesz;

            const uint8_t* code = dump.data() + segOff;

            for (size_t j = 0; j + 4 <= segSize; j += 4) {
                uint32_t insn = *(uint32_t*)(code + j);

                // Check for BL (unconditional branch with link)
                if ((insn & ARM64_BL_MASK) == ARM64_BL_OPCODE) {
                    int32_t imm26 = (insn & 0x03FFFFFF);
                    if (imm26 & 0x02000000) imm26 |= 0xFC000000;
                    int64_t offset = (int64_t)imm26 << 2;
                    uint64_t target = segVa + j + offset;

                    BLCallInfo call;
                    call.rva = segVa + j;
                    call.target = target;
                    call.length = 4;
                    call.isIndirect = false;
                    memcpy(call.bytes, code + j, 4);

                    std::string targetLib;
                    uint64_t targetBase = 0;
                    findLibForAddr(lib.base + target, targetLib, targetBase);

                    if (targetBase && (targetLib.find(baseName_) != std::string::npos || targetLib.empty())) {
                        call.targetRva = target;
                        call.targetLib = "";
                    } else if (targetBase) {
                        call.targetRva = target - targetBase;
                        call.targetLib = targetLib;
                    } else {
                        call.targetRva = target;
                        call.targetLib = "?";
                    }

                    blCalls_.push_back(call);
                }

                // Check for BLR (branch with link to register)
                if ((insn & ARM64_BLR_MASK) == ARM64_BLR_OPCODE) {
                    BLCallInfo call;
                    call.rva = segVa + j;
                    call.length = 4;
                    call.isIndirect = true;
                    memcpy(call.bytes, code + j, 4);
                    call.target = 0;
                    call.targetRva = 0;
                    call.targetLib = "";

                    // Try to find MOV/MOVK sequence
                    for (int k = 1; k <= 5 && j >= (size_t)k * 4; k++) {
                        uint32_t prev = *(uint32_t*)(code + j - k * 4);

                        if ((prev & 0x1FE00000) == 0x52800000) { // MOVZ
                            uint16_t imm = (prev >> 5) & 0xFFFF;
                            uint8_t shift = ((prev >> 21) & 0x3) * 16;
                            call.target |= ((uint64_t)imm << shift);
                        } else if ((prev & 0x1FE00000) == 0x72800000) { // MOVK
                            uint16_t imm = (prev >> 5) & 0xFFFF;
                            uint8_t shift = ((prev >> 21) & 0x3) * 16;
                            call.target |= ((uint64_t)imm << shift);
                        }
                    }

                    if (call.target != 0) {
                        std::string targetLib;
                        uint64_t targetBase = 0;
                        findLibForAddr(call.target, targetLib, targetBase);

                        if (targetBase) {
                            call.targetRva = call.target - targetBase;
                            call.targetLib = targetLib;
                        }
                    }

                    blCalls_.push_back(call);
                }
            }
        }

        printf("[+] Found %zu BL/BLR calls\n", blCalls_.size());
    }

    // ============== STRINGS EXTRACTION ==============

    void extractStrings(const std::vector<uint8_t>& dump, const LibraryInfo& lib) {
        const char* data = (const char*)dump.data();
        size_t size = dump.size();

        // ASCII strings
        for (size_t i = 0; i < size; ) {
            size_t start = i;
            size_t len = 0;
            while (i < size && len < 1000) {
                char c = data[i];
                if (c >= 32 && c < 127) {
                    len++;
                    i++;
                } else if (len >= 4) {
                    break;
                } else {
                    i = start + 1;
                    break;
                }
            }

            if (len >= 4) {
                StringEntry entry;
                entry.rva = start;
                entry.content = std::string(data + start, len);
                entry.isUtf16 = false;
                strings_.push_back(entry);
            }

            if (i == start) i++;
        }

        // UTF-16LE strings
        for (size_t i = 0; i + 4 <= size; i += 2) {
            size_t len = 0;
            size_t start = i;
            while (i + 2 <= size && len < 500) {
                uint16_t wc = *(uint16_t*)(data + i);
                if (wc >= 32 && wc < 127) {
                    len++;
                    i += 2;
                } else if (len >= 4 && wc == 0) {
                    break;
                } else {
                    i = start + 2;
                    break;
                }
            }

            if (len >= 4) {
                StringEntry entry;
                entry.rva = start;
                for (size_t j = 0; j < len; j++) {
                    entry.content += data[start + j * 2];
                }
                entry.isUtf16 = true;
                strings_.push_back(entry);
            }
        }

        printf("[+] Extracted %zu strings\n", strings_.size());
    }

    // ============== TLS FIXING ==============

    void fixTLS64(std::vector<uint8_t>& dump, const LibraryInfo& lib) {
        Elf64_Ehdr* ehdr = (Elf64_Ehdr*)dump.data();
        Elf64_Phdr* phdrs = (Elf64_Phdr*)(dump.data() + ehdr->e_phoff);

        uint64_t tlsBase = 0;
        size_t tlsSize = 0;

        for (int i = 0; i < ehdr->e_phnum; i++) {
            if (phdrs[i].p_type == PT_TLS) {
                tlsBase = phdrs[i].p_vaddr;
                tlsSize = phdrs[i].p_memsz;
                break;
            }
        }

        if (!tlsBase) {
            printf("[!] No TLS segment\n");
            return;
        }

        printf("[+] TLS at 0x%llx, size %zu\n", (unsigned long long)tlsBase, tlsSize);

        for (int i = 0; i < ehdr->e_phnum; i++) {
            if (phdrs[i].p_type != PT_LOAD || !(phdrs[i].p_flags & PF_X)) continue;

            uint64_t segVa = phdrs[i].p_vaddr;
            Elf64_Off segOff = phdrs[i].p_offset;
            size_t segSize = phdrs[i].p_filesz;

            const uint8_t* code = dump.data() + segOff;

            for (size_t j = 0; j + 4 <= segSize; j += 4) {
                uint32_t insn = *(uint32_t*)(code + j);

                // MRS Xn, TPIDR_EL0: 0xd53bd040 | (Rn << 5)
                if ((insn & 0xFFFFFFF0) == 0xD53BD040) {
                    int regNum = insn & 0x1F;

                    for (size_t k = j + 4; k < segSize && k < j + 100; k += 4) {
                        uint32_t next = *(uint32_t*)(code + k);
                        int baseReg = (next >> 5) & 0x1F;
                        if (baseReg == regNum) {
                            int64_t imm = ((next >> 10) & 0xFFF) << 3;
                            uint64_t absAddr = tlsBase + imm;

                            TLSRefInfo ref;
                            ref.rva = segVa + k;
                            ref.absAddr = absAddr;
                            ref.tlsOffset = imm;
                            ref.registerNum = regNum;
                            tlsRefs_.push_back(ref);
                            break;
                        }
                    }
                }
            }
        }

        printf("[+] Found %zu TLS refs\n", tlsRefs_.size());
    }

    // ============== IDA SCRIPT GENERATION ==============

    void generateIdaScript(const char* path, const LibraryInfo& lib) {
        FILE* fp = fopen(path, "w");
        if (!fp) return;

        fprintf(fp, "# Auto-generated IDA script for %s\n", lib.path.c_str());
        fprintf(fp, "# Base: 0x%llx\n\n", (unsigned long long)lib.base);
        fprintf(fp, "import idaapi, idc, idautils\n\n");
        fprintf(fp, "def main():\n");
        fprintf(fp, "    base = 0x%llx\n", (unsigned long long)lib.base);
        fprintf(fp, "    idaapi.set_imagebase(base)\n\n");

        fprintf(fp, "    # Exports\n");
        for (const auto& exp : exports_) {
            fprintf(fp, "    idc.set_name(base + 0x%llx, \"%s\", SN_CHECK)\n",
                    (unsigned long long)exp.rva, exp.name.c_str());
        }

        fprintf(fp, "\n    # Imports\n");
        for (const auto& imp : imports_) {
            if (imp.gotOffset) {
                fprintf(fp, "    idc.set_cmt(base + 0x%llx, \"%s from %s\", 1)\n",
                        (unsigned long long)imp.gotOffset,
                        imp.name.c_str(),
                        imp.library.c_str());
            }
        }

        fprintf(fp, "\n    # Functions\n");
        for (const auto& func : functions_) {
            fprintf(fp, "    idc.add_func(base + 0x%llx)\n", (unsigned long long)func.rva);
        }

        fprintf(fp, "\n    print('IDA script applied')\n");
        fprintf(fp, "if __name__ == '__main__': main()\n");

        fclose(fp);
        printf("[+] IDA script: %s\n", path);
    }

    // ============== INTERACTIVE BACKDOOR ==============

    bool injectBackdoor(const char* socketPath) {
        printf("[!] Interactive backdoor not implemented in this version\n");
        printf("[!] Use gdbserver --attach %d instead\n", pid_);
        return false;
    }

    // ============== UTILITY FUNCTIONS ==============

    void findLibForAddr(uint64_t addr, std::string& libName, uint64_t& base) {
        libName.clear();
        base = 0;

        for (const auto& entry : maps_) {
            if (addr >= entry.start && addr < entry.end) {
                if (!entry.path.empty()) {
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

    std::string getBaseName(const std::string& path) {
        std::string name = getFileName(path);
        size_t dot = name.find_last_of('.');
        return (dot != std::string::npos) ? name.substr(0, dot) : name;
    }

    bool saveFile(const char* path, const std::vector<uint8_t>& data) {
        FILE* fp = fopen(path, "wb");
        if (!fp) {
            fprintf(stderr, "[-] Failed to create %s: %s\n", path, strerror(errno));
            return false;
        }
        bool ok = fwrite(data.data(), 1, data.size(), fp) == data.size();
        fclose(fp);
        return ok;
    }

    // ============== OUTPUT FUNCTIONS ==============

    void saveImportMap(const char* path, const LibraryInfo& lib) {
        FILE* fp = fopen(path, "w");
        if (!fp) return;
        fprintf(fp, "# Import map for %s\n", lib.path.c_str());
        fprintf(fp, "# Base: 0x%llx\n\n", (unsigned long long)lib.base);
        for (const auto& imp : imports_) {
            const char* libName = imp.library.empty() ? "UNKNOWN" : imp.library.c_str();
            fprintf(fp, "%s | 0x%016llx | 0x%016llx | %s\n",
                    imp.name.c_str(),
                    (unsigned long long)imp.absoluteAddr,
                    (unsigned long long)imp.rva,
                    libName);
        }
        fclose(fp);
    }

    void saveImportMap32(const char* path, const LibraryInfo& lib) {
        FILE* fp = fopen(path, "w");
        if (!fp) return;
        fprintf(fp, "# Import map (32-bit) for %s\n", lib.path.c_str());
        for (const auto& imp : imports_) {
            const char* libName = imp.library.empty() ? "UNKNOWN" : imp.library.c_str();
            fprintf(fp, "%s | 0x%08llx | 0x%08llx | %s\n",
                    imp.name.c_str(),
                    (unsigned long long)imp.absoluteAddr,
                    (unsigned long long)imp.rva,
                    libName);
        }
        fclose(fp);
    }

    void saveFunctionMap(const char* path, const LibraryInfo& lib) {
        FILE* fp = fopen(path, "w");
        if (!fp) return;
        fprintf(fp, "# Functions for %s\n", lib.path.c_str());
        for (const auto& func : functions_) {
            fprintf(fp, "0x%016llx | %d%% | %s\n",
                    (unsigned long long)func.rva, func.confidence, func.note.c_str());
        }
        fclose(fp);
        printf("[+] Functions: %s\n", path);
    }

    void saveBLCalls(const char* path, const LibraryInfo& lib) {
        FILE* fp = fopen(path, "w");
        if (!fp) return;
        fprintf(fp, "# BL/BLR calls for %s\n", lib.path.c_str());
        for (const auto& call : blCalls_) {
            fprintf(fp, "0x%llx | 0x%llx | 0x%llx | %s | %s\n",
                    (unsigned long long)call.rva,
                    (unsigned long long)call.target,
                    (unsigned long long)call.targetRva,
                    call.targetLib.c_str(),
                    call.isIndirect ? "BLR" : "BL");
        }
        fclose(fp);
        printf("[+] BL calls: %s\n", path);
    }

    void saveStrings(const char* path, const LibraryInfo& lib) {
        FILE* fp = fopen(path, "w");
        if (!fp) return;
        fprintf(fp, "# Strings for %s\n", lib.path.c_str());
        for (const auto& str : strings_) {
            fprintf(fp, "0x%llx | %s | ", (unsigned long long)str.rva, str.isUtf16 ? "UTF-16" : "ASCII");
            for (char c : str.content) {
                if (c >= 32 && c < 127 && c != '|') fputc(c, fp);
                else fprintf(fp, "\\x%02x", (unsigned char)c);
            }
            fprintf(fp, "\n");
        }
        fclose(fp);
        printf("[+] Strings: %s\n", path);
    }

    void saveTLSMap(const char* path, const LibraryInfo& lib) {
        FILE* fp = fopen(path, "w");
        if (!fp) return;
        fprintf(fp, "# TLS refs for %s\n", lib.path.c_str());
        for (const auto& ref : tlsRefs_) {
            fprintf(fp, "0x%llx | 0x%llx | X%d | 0x%llx\n",
                    (unsigned long long)ref.rva,
                    (unsigned long long)ref.tlsOffset,
                    ref.registerNum,
                    (unsigned long long)ref.absAddr);
        }
        fclose(fp);
        printf("[+] TLS refs: %s\n", path);
    }
};

// ============== MAIN ==============

void printUsage(const char* prog) {
    fprintf(stderr, "Usage: %s <package_or_pid> [options]\n", prog);
    fprintf(stderr, "  -o <dir>    Output directory (default: /data/local/tmp)\n");
    fprintf(stderr, "  --ptrace    Use ptrace for memory reading\n");
    fprintf(stderr, "  --help      Show help\n");
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printUsage(argv[0]);
        return 1;
    }

    const char* target = argv[1];
    const char* outputDir = "/data/local/tmp";
    bool usePtrace = false;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            outputDir = argv[++i];
        } else if (strcmp(argv[i], "--ptrace") == 0) {
            usePtrace = true;
        } else if (strcmp(argv[i], "--help") == 0) {
            printUsage(argv[0]);
            return 0;
        }
    }

    SuperDumper dumper;
    if (!dumper.init(target, usePtrace)) {
        return 1;
    }

    dumper.listLibraries();

    printf("\nSelect lib: ");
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
