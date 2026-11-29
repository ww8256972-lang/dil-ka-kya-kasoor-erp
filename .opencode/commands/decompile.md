---
description: Decompile an Android APK with jadx + apktool and framework detection
---

Decompile an Android APK using jadx + apktool with automatic framework detection.

APK path: $ARGUMENTS

Steps:
1. Ensure PATH: `export PATH="$HOME/tools/jadx/bin:$HOME/tools/bin:$PATH"`
2. Run: `bash android-pt/scripts/decompile.sh --deobf $ARGUMENTS`
3. After decompilation, read the AndroidManifest.xml
4. Report: package name, target SDK version, all permissions, exported components, intent filters
5. Note the detected framework (native Java/Kotlin, Flutter, React Native, Xamarin, Unity)
6. If a cross-platform framework is detected, read `android-pt/references/cross-framework.md` and advise on the specific toolchain and analysis workflow needed
7. List the key source files in the app's own package directory

If no APK path is provided in $ARGUMENTS, ask the user for the APK file path.
