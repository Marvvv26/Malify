/*
   Malify built-in rules. These ship with the app and are always loaded.
   Community rule sets (YARA-Forge etc.) are delivered separately through the
   daily definitions update.
*/

rule Malify_EICAR_Test_File
{
    meta:
        description = "EICAR anti-malware test file (harmless, used to test detection)"
        severity = "low"
        author = "Malify"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        // EICAR test string as hex, so this file isn't itself detected as EICAR
        $eicar = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        $eicar in (0..256)
}

rule Malify_Script_PowerShell_EncodedDownloadCradle
{
    meta:
        description = "Script launches PowerShell with an encoded command plus download/execution primitives"
        severity = "high"
        author = "Malify"
    strings:
        $ps = "powershell" nocase
        $enc1 = /-e(nc(odedcommand)?)?\s+[A-Za-z0-9+\/=]{40,}/ nocase
        $dl1 = "DownloadString" nocase
        $dl2 = "DownloadFile" nocase
        $dl3 = "Invoke-WebRequest" nocase
        $dl4 = "Net.WebClient" nocase
        $ex1 = "IEX" nocase
        $ex2 = "Invoke-Expression" nocase
        $hid = /-w(indowstyle)?\s+h(idden)?/ nocase
    condition:
        filesize < 2MB and $ps and $enc1 and ($hid or any of ($dl*) or any of ($ex*))
}

rule Malify_Script_LOLBin_Remote_Payload
{
    meta:
        description = "Script uses a Windows LOLBin to fetch or run a remote payload"
        severity = "high"
        author = "Malify"
    strings:
        $a1 = /mshta(\.exe)?\s+["']?(https?|javascript|vbscript):/ nocase
        $a2 = /regsvr32(\.exe)?\s+.{0,40}\/i:https?:\/\// nocase
        $a3 = /rundll32(\.exe)?\s+.{0,40}javascript:/ nocase
        $a4 = /certutil(\.exe)?\s+.{0,40}-urlcache\s+.{0,20}-f\s+https?:\/\// nocase
        $a5 = /bitsadmin(\.exe)?\s+.{0,40}\/transfer\s+.{0,80}https?:\/\// nocase
    condition:
        filesize < 5MB and any of them
}

rule Malify_Shortcut_Suspicious_Commandline
{
    meta:
        description = "Windows shortcut (.lnk) that launches a script interpreter with hidden/encoded arguments"
        severity = "high"
        author = "Malify"
    strings:
        $lnk_magic = { 4C 00 00 00 01 14 02 00 }
        $i1 = "powershell" nocase wide
        $i2 = "cmd.exe" nocase wide
        $i3 = "mshta" nocase wide
        $i4 = "wscript" nocase wide
        $s1 = "-enc" nocase wide
        $s2 = "hidden" nocase wide
        $s3 = "http" nocase wide
    condition:
        $lnk_magic at 0 and filesize < 200KB and any of ($i*) and 2 of ($s*)
}

rule Malify_Office_AutoOpen_Macro_Shell
{
    meta:
        description = "Office macro source with auto-execution trigger and shell/download behaviour"
        severity = "medium"
        author = "Malify"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "Document_Open" nocase
        $auto3 = "Workbook_Open" nocase
        $sh1 = "WScript.Shell" nocase
        $sh2 = "Shell(" nocase
        $sh3 = "CreateObject(\"MSXML2.XMLHTTP" nocase
        $sh4 = "URLDownloadToFile" nocase
    condition:
        filesize < 20MB and any of ($auto*) and 2 of ($sh*)
}

rule Malify_Script_Unix_Download_Exec
{
    meta:
        description = "Shell script pipes a remote download straight into a shell, or opens a /dev/tcp reverse shell"
        severity = "medium"
        author = "Malify"
    strings:
        $sh = /^#!\s*\/(usr\/)?bin\/(env\s+)?(ba|da|z)?sh/
        $p1 = /(curl|wget)\s[^\n|;]{0,200}\|\s*(sudo\s+)?(ba|da|z)?sh\b/
        $p2 = /\/dev\/tcp\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d+/
        $p3 = /base64\s+(-d|--decode)[^\n]{0,80}\|\s*(ba|da|z)?sh\b/
    condition:
        filesize < 1MB and $sh at 0 and any of ($p*)
}
