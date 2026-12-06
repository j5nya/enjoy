<div align="center">

# enjoy

Single-file console Minecraft ScreenShare checker for Windows.

</div>

<br>

### Usage

1. Download [`enjoy.bat`](enjoy.bat) and double-click to run.
2. Or drag and drop a `.jar` file / `mods` folder directly onto `enjoy.bat` for a quick static scan.
3. For full access to `Prefetch`, `USN Journal`, `Security EventLog`, and `DPS`/`PcaSvc` memory, select `[4]` (Run as Administrator) in the menu.

### Controls

| Action | Input |
| :--- | :--- |
| Tabs & rows | Mouse click, `←` `→`, `Tab`, `1`–`8`, `↑` `↓`, scroll wheel |
| Copy summary | `C` or click `[c]` |
| Back to menu | `M` or click `[m]` |
| Exit | `Esc` / `Q` |

**CLI arguments**

```bat
enjoy.bat --full                  :: full PC check
enjoy.bat --ram                   :: live processes, RAM & sync checks only
enjoy.bat "C:\path\to\mods"       :: static scan of a file or folder
enjoy.bat --full --json           :: output JSON report
enjoy.bat --full --no-pause       :: compact non-interactive output
```

### Requirements

- Windows 10 / 11 (x64)
- Built-in Windows PowerShell 5.1 and .NET Framework 4.8 (pre-installed)
