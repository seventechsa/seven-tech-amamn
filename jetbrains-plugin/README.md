# Seven Tech Amamn — JetBrains IDE Plugin

Companion plugin for **PhpStorm, IntelliJ IDEA, PyCharm, and WebStorm**.

## Security Design
- Invokes the fixed `seven-tech-amamn` CLI from system `PATH` only (never reads executable paths from untrusted project repositories).
- Runs 100% locally in a background IDE task.

## Build
```bash
./gradlew buildPlugin
```
