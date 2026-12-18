# Changelog

## 3.4.0

- updated detections

## 3.3.0

- better detections

## 3.2.0

- new Strings tab: the game's memory is searched for 119 cheat strings (client names like Vape, Novoline, Raven B+, module names like KillAura, AutoClicker, TriggerBot, and ClickGUI / self-destruct / injector text), as UTF-8 and UTF-16
- whole-word matching, so "Scaffolding" or a player called "ClosetTriggerBot" doesn't count
- strings found only in the Java heap are capped at CHECK, since they can be chat or a server name
- one summary finding lists the hits, so they are in the exported report too

## 3.1.0

- better detections

## 3.0.0

Rewritten from scratch in C++.

- single exe, no .NET
- JIT code cache, libffi and overlay trampolines are recognised, so RWX memory in a normal game no longer floods the list
- hooks are found by comparing loaded code with the file on disk; graphics-driver stubs and Discord / OBS / Medal / NVIDIA hooks are named
- thread start addresses, with Java's own thread names
- launch options read from the process itself (agents, bootclasspath, debug flags), launcher agents recognised
- late Attach API use
- jars that were deleted while still open, and a content check of the mods folder
- memory search for client and module names
- every finding has a "what it means" and a "check it yourself" part
- DLLs and Threads tabs, HTML / text report, `--report` for running it without a window
- credits changed to pxych
