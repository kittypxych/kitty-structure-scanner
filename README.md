# Kitty Structure Scanner

Looks inside a running Minecraft (`javaw.exe`) and tells you if something is in there that shouldn't be: injected DLLs, Java agents, code with no file behind it, hooks, cheat classes.

It is for the moment in a screenshare where the player still has the game open. Every result explains what it means and how to confirm it yourself in System Informer.

## Download

Grab `KittyStructureScanner.exe` from [Releases](https://github.com/kittypxych/kitty-structure-scanner/releases/latest) and run it as admin.

Or paste this into cmd or PowerShell (same line works in both):

```
cmd /c "cd /d %TEMP% && curl.exe -sLo KittyStructureScanner.exe https://github.com/kittypxych/kitty-structure-scanner/releases/latest/download/KittyStructureScanner.exe && start KittyStructureScanner.exe"
```

Windows 10 or 11, 64-bit. One exe, nothing to install.

## Using it

1. Leave the game running. Don't let the player close it.
2. Pick the game in the list (it finds Java processes itself) and press **Scan**. About 20 seconds.
3. Read the Findings tab from the top. The DLLs and Threads tabs show everything it saw, worst first. The Strings tab lists every cheat string found in the game's memory, with the text around it.

| Label | What it means |
|---|---|
| **STRONG** | Very hard to explain innocently: a jar that was loaded and then deleted, executable memory holding a program with no file behind it, a thread starting in such memory. Confirm it in System Informer while the game is still open. |
| **SUSPICIOUS** | A real lead that needs one more step: an unsigned DLL from Temp or Downloads, an agent loaded while the game was running, cheat names in a mod. |
| **CHECK** | Ask the player about it. A mod changed after the game started, a disabled mod with cheat labels, something attached to Java late. |
| **NOTE** | Normal things listed so you know they were seen (overlays, recorders, launcher agents). |

## What it looks at

**Memory**
- executable memory that isn't backed by a file, with the JIT code cache, libffi and known overlay trampolines taken out first so they don't drown everything
- PE headers sitting in private memory (manual mapping, reflective loading)
- hooks: code in loaded DLLs compared against the file on disk. Graphics-driver stubs and overlay hooks from Discord, OBS, Medal, NVIDIA are named as what they are.

**DLLs**
- every module: where it sits, who signed it, whether the file still exists, whether it's a known native of a normal mod
- DLLs loaded from Temp, Downloads, Desktop, a USB stick, the Recycle Bin
- modules hidden from the loader list but still mapped

**Threads**
- where each thread starts. A thread starting in memory that belongs to no DLL is how most injected clients run.
- Java's own thread names, so a thread that isn't the JVM's stands out

**How the game was started**
- `-javaagent`, `-agentpath`, `-agentlib`, `-Xbootclasspath`, debug (JDWP) flags, attach disabled
- agents that were loaded but are missing from the command line
- agents the launcher adds itself (Lunar, Modrinth, LabyMod) are recognised
- an agent whose jar no longer exists
- late use of Java's Attach API (something connected to the JVM minutes after it started)

**Jars and classes**
- every jar the game has open, including ones deleted from disk while still loaded
- the mods folder: cheat module names inside jars, jars changed after the game started, files that aren't really jars, executables hidden inside jars
- the game's memory for class names of known clients and module names (KillAura, Reach, Velocity and so on)

## What it can't do

- Nothing here sees a DMA card or a second PC. That attack never touches the game process from inside Windows.
- A kernel driver can hide memory from any user-mode scanner, this one included.
- If the player closed the game, there is nothing to scan. Use the [Event Scanner](https://github.com/kittypxych/kitty-event-scanner) for what happened before.
- A cheat that renames every class and string won't match the name lists. The memory and thread checks don't depend on names, the string search does.
- A clean scan means nothing matching current rules was found. It is not proof.

## Safe to run?

- It only reads. It opens the game with read access, injects nothing, suspends nothing and changes nothing. The game keeps running.
- No network code. Nothing leaves the PC.
- Not packed or obfuscated. Releases are built by GitHub Actions from this source with the SHA-256 attached.
- Reading another process's memory is exactly what antivirus heuristics dislike, so an unsigned build may get flagged. Check the hash or build it yourself.

Admin is needed to read the game's memory, threads and open files.

## Command line

```
KittyStructureScanner.exe --report out.html [--pid 1234]
```

Exit code 2 = STRONG findings, 1 = SUSPICIOUS, 0 = neither, 3 = couldn't scan.

## Building

Needs CMake, Ninja and MinGW-w64 (GCC 13 or newer). That is what the releases are built with. MSVC should work too but I don't test it.

```
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

Dependencies are in `third_party/` ([Dear ImGui](https://github.com/ocornut/imgui), [miniz](https://github.com/richgel999/miniz)), both MIT.

## Credits

Made by **pxych**. More tools at [github.com/kittypxych](https://github.com/kittypxych).

If it flags a normal mod or misses a client, open an issue with the exported report.

MIT licensed.
