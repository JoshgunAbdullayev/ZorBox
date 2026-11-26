
rule NetworkConnections {
    strings:
        $url = /https?:\/\/[^\s<>"{}|\^`\[\]]+/ ascii
        $download = "DownloadFile" ascii
        $webclient = "WebClient" ascii
    condition:
        ($url and ($download or $webclient))
}
