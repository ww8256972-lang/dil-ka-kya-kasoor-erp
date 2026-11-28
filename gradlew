#!/bin/sh
# Gradle wrapper shim: exec system gradle if ./gradle-wrapper.jar absent.
if [ -f "$APP_HOME/gradle-wrapper.jar" ] || [ -f "gradle/wrapper/gradle-wrapper.jar" ]; then
    exec java -cp "gradle/wrapper/gradle-wrapper.jar" org.gradle.wrapper.GradleWrapperMain "$@"
fi
GRADLE_BIN="${GRADLE_BIN:-/root/gradle-9.3.1/bin/gradle}"
if [ -x "$GRADLE_BIN" ]; then
    exec "$GRADLE_BIN" "$@"
fi
TERMUX_GRADLE="/data/user/0/ai.antigem/files/usr/var/lib/proot-distro/containers/ubuntu/rootfs/root/gradle-9.3.1/bin/gradle"
if [ -x "$TERMUX_GRADLE" ]; then
    exec "$TERMUX_GRADLE" "$@"
fi
if command -v gradle >/dev/null 2>&1; then
    exec gradle "$@"
fi
echo "gradlew: gradle not found" >&2
exit 1
