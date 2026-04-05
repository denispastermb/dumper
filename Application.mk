# Application.mk - конфигурация приложения NDK
# ARM64 Android API 21+

# Целевая архитектура: только ARM64
APP_ABI := arm64-v8a

# Минимальная версия API (Android 5.0)
APP_PLATFORM := android-21

# Включить Position Independent Executable (PIE) для ASLR
APP_PIE := true

# Статическая линковка C++ runtime (минимум зависимостей)
APP_STL := c++_static

# Режим сборки: release с оптимизацией
APP_OPTIM := release

# Флаги для всех модулей
APP_CFLAGS := -O2 -fvisibility=hidden -fPIE -pie
APP_LDFLAGS := -fPIE -pie

# Отключить C++ исключения и RTTI для уменьшения размера
APP_CPPFLAGS := -fno-exceptions -fno-rtti
