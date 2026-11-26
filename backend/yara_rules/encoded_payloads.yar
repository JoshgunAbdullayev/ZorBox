
rule EncodedPayload {
    meta:
        description = "Detects suspiciously long encoded payloads (base64 / hex)"
        // Previous rule matched 40-char base64 which false-positives on every
        // PDF (fonts, images, XRef tables all use base64 streams).
        // Fixes: require 200+ chars, exclude PDFs/Office docs, need 3+ hits.

    strings:
        $base64_long = /[A-Za-z0-9+\/]{200,}={0,2}/ ascii
        $hex_long    = /[0-9A-Fa-f]{200,}/ ascii

    condition:
        // Exclude PDF (%PDF) and Office/ZIP (PK) magic bytes
        not (uint32(0) == 0x46445025 or uint16(0) == 0x4B50) and
        (#base64_long + #hex_long) >= 3
}
