#!/bin/bash

# build.sh - Build and deploy script for Android ELF dumpers
# Supports: super_dumper, dumper_fix

set -e

# Configuration
ANDROID_ABI="arm64-v8a"
DEVICE_DIR="/data/local/tmp"
BUILD_TARGET="${1:-super_dumper}"  # Default to super_dumper

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

print_status() { echo -e "${GREEN}[+]${NC} $1"; }
print_error() { echo -e "${RED}[-]${NC} $1"; }
print_warning() { echo -e "${YELLOW}[!]${NC} $1"; }

check_ndk() {
    if [ -z "$ANDROID_NDK_HOME" ] && [ -z "$ANDROID_NDK" ]; then
        print_error "Set ANDROID_NDK_HOME or ANDROID_NDK environment variable"
        exit 1
    fi
    NDK_PATH="${ANDROID_NDK_HOME:-$ANDROID_NDK}"
    print_status "Using NDK: $NDK_PATH"
}

build() {
    print_status "Building $BUILD_TARGET for $ANDROID_ABI..."
    
    "$NDK_PATH/ndk-build" NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=Android.mk \
        NDK_APPLICATION_MK=Application.mk APP_ABI=$ANDROID_ABI
    
    if [ -f "libs/$ANDROID_ABI/$BUILD_TARGET" ]; then
        cp "libs/$ANDROID_ABI/$BUILD_TARGET" ./$BUILD_TARGET
        print_status "Build successful: $BUILD_TARGET"
        file "$BUILD_TARGET"
    else
        print_error "Build failed!"
        exit 1
    fi
}

deploy() {
    print_status "Deploying to device..."
    
    if ! adb devices | grep -q "device$"; then
        print_error "No device connected!"
        exit 1
    fi
    
    adb push "$BUILD_TARGET" "$DEVICE_DIR/"
    adb shell "chmod 755 $DEVICE_DIR/$BUILD_TARGET"
    
    print_status "Deployed to $DEVICE_DIR/$BUILD_TARGET"
    
    # Show usage based on target
    if [ "$BUILD_TARGET" = "super_dumper" ]; then
        echo ""
        print_status "Usage examples:"
        echo "  adb shell su -c '$DEVICE_DIR/super_dumper com.example.app'"
        echo "  adb shell su -c '$DEVICE_DIR/super_dumper 12345 --ptrace'"
        echo "  adb shell su -c '$DEVICE_DIR/super_dumper com.game -o /sdcard/dumps'"
    else
        echo ""
        print_status "Usage:"
        echo "  adb shell su -c '$DEVICE_DIR/dumper_fix com.example.app'"
    fi
}

# Main
main() {
    check_ndk
    
    # Clean previous builds
    rm -rf libs obj 2>/dev/null || true
    
    # Build
    build
    
    # Deploy if device connected
    if adb devices | grep -q "device$"; then
        deploy
    else
        print_warning "No device connected. Binary saved as: $BUILD_TARGET"
    fi
}

print_status "Android ELF Dumper Build Script"
print_status "Target: $BUILD_TARGET"
main "$@"
