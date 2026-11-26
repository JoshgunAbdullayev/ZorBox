
rule SuspiciousPowerShell {
    strings:
        $ps1 = "Invoke-Expression" ascii
        $ps2 = "IEX" ascii
        $ps3 = "DownloadString" ascii
        $ps4 = "Net.WebClient" ascii
    condition:
        2 of them
}
