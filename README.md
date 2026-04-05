<<<<<<< HEAD
# Super Dumper - Advanced Android ELF Library Dumper & Analyzer

Продвинутый инструмент для дампинга и анализа ELF библиотек на Android. Поддерживает arm64-v8a и armeabi-v7a.

## Возможности

### Основные (обязательные)
- **Выбор процесса** по имени пакета или PID
- **Список библиотек** с фильтрацией системных (/system, /vendor, /apex)
- **Дампинг из памяти** через /proc/pid/mem, process_vm_readv, или ptrace
- **Парсинг ELF** - заголовки, динамическая секция, символы
- **Фикс импортов** - конвертация абсолютных адресов в RVA

### Дополнительные (реализованы)
A. **Восстановление .symtab** - создание таблицы символов из .dynsym для strip'нутых библиотек
B. **Обход антидампинга** - ptrace + process_vm_readv как fallback
C. **Реконструкция функций** - поиск прологов ARM64
D. **Анализ BL/BLR** - поиск вызовов с абсолютными адресами
E. **IDA скрипт** - автоматическая генерация скрипта для IDA Pro
Ж. **Поиск строк** - ASCII и UTF-16 строки в дампе
З. **TLS фикс** - поиск ссылок на TLS переменные
И. **32-bit поддержка** - адаптация для armeabi-v7a

## Сборка

```bash
# Установите переменную окружения NDK
export ANDROID_NDK_HOME=/path/to/android-ndk

# Сборка super_dumper (по умолчанию)
./build.sh

# Или явно указать цель
./build.sh super_dumper
./build.sh dumper_fix
```

## Использование

```bash
# Базовый запуск
adb shell su -c "/data/local/tmp/super_dumper com.example.app"

# С указанием PID
adb shell su -c "/data/local/tmp/super_dumper 12345"

# Использовать ptrace для чтения памяти (обход некоторых антидампов)
adb shell su -c "/data/local/tmp/super_dumper com.game --ptrace"

# Указать выходную директорию
adb shell su -c "/data/local/tmp/super_dumper com.game -o /sdcard/dumps"
```

### Пример вывода

```
[+] PID: 12345
[+] Non-system libs:
  1. /data/app/.../libgame.so (base=0x7a100000, 5242880 bytes)
  2. /data/data/.../libhelper.so (base=0x7b200000, 1048576 bytes)

Select lib: 1

[+] Processing: /data/app/.../libgame.so
[+] Base: 0x7a100000, Size: 5242880
[+] Target is 64-bit
[+] Dumped 5242880 bytes
[+] Raw dump: /data/local/tmp/libgame.dump
[+] Fixing imports...
[+] Fixed 47 imports
[+] Restoring symbol table...
[+] With symtab: /data/local/tmp/libgame_fixed_with_symtab.so
[+] Fixed dump: /data/local/tmp/libgame_fixed.so
[+] Reconstructing functions...
[+] Found 123 function candidates
[+] Functions: /data/local/tmp/libgame.functions.txt
[+] Analyzing BL/BLR calls...
[+] Found 156 BL/BLR calls
[+] BL calls: /data/local/tmp/libgame.calls.txt
[+] Extracting strings...
[+] Extracted 847 strings
[+] Strings: /data/local/tmp/libgame.strings.txt
[+] Fixing TLS references...
[+] Found 12 TLS refs
[+] TLS refs: /data/local/tmp/libgame.tls.txt
[+] Generating IDA script...
[+] IDA script: /data/local/tmp/libgame.ida.py
[+] Done!
```

## Выходные файлы

| Файл | Описание |
|------|----------|
| `*.dump` | Сырой дамп памяти |
| `*_fixed.so` | Исправленная библиотека (GOT заполнен RVA) |
| `*_fixed_with_symtab.so` | + восстановленная таблица символов |
| `*.imports` | Карта импортов (символ → библиотека → RVA) |
| `*.functions.txt` | Найденные функции (эвристика) |
| `*.calls.txt` | BL/BLR вызовы с разрешенными адресами |
| `*.strings.txt` | Извлеченные строки |
| `*.tls.txt` | TLS ссылки |
| `*.ida.py` | Скрипт для IDA Pro |

## Формат карты импортов

```
malloc | 0x0000007f4c1230 | 0x0000000000001230 | libc.so
free   | 0x0000007f4c1250 | 0x0000000000001250 | libc.so
JNI_OnLoad | 0x0000007b212345 | 0x0000000000012345 | libhelper.so
```

## Маркеры адресов

| Маркер | Значение |
|--------|----------|
| `0x0000XXXX` | Валидный RVA |
| `0xDEADBEEF` | Абсолютный адрес, библиотека не определена |
| `0xFFFFFFFF` | Нулевой импорт или ошибка чтения |

## Использование с IDA Pro

1. Откройте `*_fixed_with_symtab.so` в IDA
2. Запустите сгенерированный скрипт `*.ida.py` (File → Script file...)
3. Скрипт установит базу образа, создаст имена для импортов и функций

## Требования

- Android устройство с root доступом
- NDK r23+ для сборки
- arm64-v8a (основная архитектура)
- armeabi-v7a (ограниченная поддержка)

## Технические детали

### Фикс импортов
1. Парсит `.dynamic` → находит `DT_PLTGOT`, `DT_JMPREL`
2. Читает реальные адреса из GOT целевого процесса
3. Определяет библиотеку по `/proc/pid/maps`
4. RVA = absolute - base
5. Записывает RVA обратно в дамп

### Восстановление .symtab
- Копирует `.dynsym` в новую секцию `.symtab`
- Копирует `.dynstr` в `.strtab`
- Создает section header table
- Обновляет ELF header (e_shoff, e_shnum)

### Анти-антидамп
1. Пробует `/proc/pid/mem` (быстрый)
2. Fallback: `process_vm_readv` (обходит некоторые защиты)
3. Fallback: `ptrace` (медленный, но надежный)

### Реконструкция функций
Ищет прологи ARM64:
- `stp x29, x30, [sp, #-16]!` (0xFD7BBFA9)
- `mov x29, sp` (0xFD030091)
- `sub sp, sp, #N` (0xFF4300D1)

## Ограничения

- Не поддерживает packed/обфусцированные библиотеки (UPX, O-LLVM с control-flow flattening)
- Реконструкция функций - эвристическая, не 100% точная
- Интерактивный бэкдор не реализован (требует инъекции shellcode)

## Безопасность

Инструмент предназначен для:
- Исследования собственных приложений
- Анализа вредоносного ПО
- Образовательных целей

**Не используйте на приложениях без соответствующих прав!**

## Лицензия

MIT License

## Оригинальный dumper_fix

Для базового использования (только дампинг + фикс импортов) доступен оригинальный `dumper_fix`:

```bash
./build.sh dumper_fix
```

Этот инструмент делает только базовый дампинг и фикс импортов без дополнительного анализа.
=======
# dumper
>>>>>>> da206c57cbbbaa6713731fa485b9ad42b33cc173
