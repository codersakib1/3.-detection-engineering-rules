rule SUSP_Office_Macro_AutoExec_Launcher
{
    meta:
        description = "Office macro that auto-runs, launches code, and downloads or obfuscates content"
        author      = "codersakib1"
        date        = "2026-12-27"
        version     = "1.0"
        severity    = "high"
        mitre       = "T1566.001, T1204.002, T1059.005"
        scope       = "OLE files, extracted vbaProject.bin, VBA source, olevba output"

    strings:
        // VBA source or olevba output
        $src1 = "Attribute VB_Name" ascii nocase
        $src2 = "VBA MACRO " ascii

        // A: runs without a further click
        $auto1 = "AutoOpen" ascii wide nocase fullword
        $auto2 = "Auto_Open" ascii wide nocase fullword
        $auto3 = "Document_Open" ascii wide nocase fullword
        $auto4 = "Workbook_Open" ascii wide nocase fullword
        $auto5 = "AutoExec" ascii wide nocase fullword

        // B: starts another program
        $exec1 = "WScript.Shell" ascii wide nocase
        $exec2 = "Shell.Application" ascii wide nocase
        $exec3 = "Win32_Process" ascii wide nocase
        $exec4 = "powershell" ascii wide nocase
        $exec5 = "mshta" ascii wide nocase fullword
        $exec6 = "rundll32" ascii wide nocase fullword

        // C: downloads a payload
        $net1 = "MSXML2.XMLHTTP" ascii wide nocase
        $net2 = "MSXML2.ServerXMLHTTP" ascii wide nocase
        $net3 = "WinHttp.WinHttpRequest" ascii wide nocase
        $net4 = "URLDownloadToFile" ascii wide nocase
        $net5 = "ADODB.Stream" ascii wide nocase

        // D: hides strings
        $obf1 = "StrReverse" ascii wide nocase fullword
        $obf2 = /(Chr[W$]?\(\d{1,3}\)\s*&\s*){4,}/ ascii nocase
        $obf3 = "FromBase64String" ascii wide nocase
        $obf4 = "bin.base64" ascii wide nocase

    condition:
        filesize < 10MB
        and (uint32be(0) == 0xD0CF11E0 or any of ($src*))
        and any of ($auto*)
        and any of ($exec*)
        and any of ($net*, $obf*)
}
