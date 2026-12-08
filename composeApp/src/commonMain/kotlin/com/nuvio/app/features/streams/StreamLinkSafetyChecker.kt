package com.nuvio.app.features.streams

import com.nuvio.app.features.addons.httpRequestRaw

enum class StreamSafetyLevel {
    SAFE,
    CHECKING,
    CAUTION,
    DANGER,
}

data class StreamSafetyReport(
    val level: StreamSafetyLevel,
    val badgeText: String,
    val detailText: String,
)

internal object StreamLinkSafetyChecker {

    private val urlCache = mutableMapOf<String, StreamSafetyReport>()
    private val hostMalwareCache = mutableMapOf<String, Boolean>()

    private val DANGEROUS_EXTENSIONS = listOf(".apk", ".exe", ".msi", ".bat", ".scr", ".sh", ".jar")
    private val VIDEO_MIME_PREFIXES = listOf(
        "video/",
        "audio/",
        "application/vnd.apple.mpegurl",
        "application/x-mpegurl",
        "application/dash+xml",
        "application/octet-stream",
        "binary/octet-stream",
    )

    fun quickEvaluate(stream: StreamItem): StreamSafetyReport {
        val rawUrl = stream.url?.trim().orEmpty()
        val lowerUrl = rawUrl.lowercase()
        val isDebridCached = stream.debridResolved ||
            stream.debridCacheStatus?.state == StreamDebridCacheState.CACHED

        if (!isDebridCached && (
                lowerUrl.startsWith("magnet:") ||
                lowerUrl.startsWith("torrent://") ||
                !stream.infoHash.isNullOrBlank() ||
                stream.streamType.equals("p2p", ignoreCase = true)
            )
        ) {
            return StreamSafetyReport(
                level = StreamSafetyLevel.CAUTION,
                badgeText = "P2P • IP Exposed",
                detailText = "BitTorrent peer connection exposes your public IP unless using a VPN",
            )
        }

        if (!stream.ytId.isNullOrBlank()) {
            return StreamSafetyReport(
                level = StreamSafetyLevel.SAFE,
                badgeText = "Safe • YouTube",
                detailText = "Official HTTPS YouTube stream",
            )
        }

        if (!stream.nzbUrl.isNullOrBlank()) {
            val secureNzb = stream.nzbUrl.trim().lowercase().startsWith("https://")
            return if (secureNzb) {
                StreamSafetyReport(
                    level = StreamSafetyLevel.SAFE,
                    badgeText = "Safe • Usenet HTTPS",
                    detailText = "Encrypted NZB source",
                )
            } else {
                StreamSafetyReport(
                    level = StreamSafetyLevel.CAUTION,
                    badgeText = "Caution • HTTP NZB",
                    detailText = "Unencrypted NZB fetch URL",
                )
            }
        }

        if (rawUrl.isEmpty() && !stream.externalUrl.isNullOrBlank()) {
            return StreamSafetyReport(
                level = StreamSafetyLevel.CAUTION,
                badgeText = "External Webpage",
                detailText = "Opens an external browser link instead of a direct media stream",
            )
        }

        if (rawUrl.isEmpty()) {
            return StreamSafetyReport(
                level = StreamSafetyLevel.SAFE,
                badgeText = "Addon Resolved",
                detailText = "Resolved internally by ${stream.addonName}",
            )
        }

        urlCache[rawUrl]?.let { return it }

        val cleanPath = lowerUrl.substringBefore('?').substringBefore('#')
        if (DANGEROUS_EXTENSIONS.any { cleanPath.endsWith(it) }) {
            return StreamSafetyReport(
                level = StreamSafetyLevel.DANGER,
                badgeText = "Danger • Executable File",
                detailText = "Direct link points to an installer/executable instead of video",
            ).also { urlCache[rawUrl] = it }
        }

        if (lowerUrl.startsWith("http://")) {
            return StreamSafetyReport(
                level = StreamSafetyLevel.CAUTION,
                badgeText = "Caution • Unencrypted HTTP",
                detailText = "Stream URL and traffic are unencrypted on your network",
            )
        }

        if (lowerUrl.startsWith("https://")) {
            val label = if (isDebridCached) "Debrid HTTPS • Checking..." else "HTTPS • Checking..."
            return StreamSafetyReport(
                level = StreamSafetyLevel.CHECKING,
                badgeText = label,
                detailText = "Verifying host reputation, redirects, and media headers",
            )
        }

        return StreamSafetyReport(
            level = StreamSafetyLevel.CAUTION,
            badgeText = "Unknown Scheme",
            detailText = "Non-standard stream protocol",
        )
    }

    suspend fun inspect(stream: StreamItem): StreamSafetyReport {
        val initial = quickEvaluate(stream)
        val rawUrl = stream.url?.trim().orEmpty()
        if (initial.level != StreamSafetyLevel.CHECKING || !rawUrl.lowercase().startsWith("https://")) {
            return initial
        }
        urlCache[rawUrl]?.let { return it }

        val isDebrid = stream.debridResolved ||
            stream.debridCacheStatus?.state == StreamDebridCacheState.CACHED
        val initialHost = extractHost(rawUrl)

        if (initialHost.isNotEmpty() && isHostFlaggedByUrlhaus(initialHost)) {
            return StreamSafetyReport(
                level = StreamSafetyLevel.DANGER,
                badgeText = "Danger • Flagged Host",
                detailText = "Domain ($initialHost) is listed on URLhaus malware database",
            ).also { urlCache[rawUrl] = it }
        }

        val probeReport = probeHeadersAndRedirects(rawUrl, initialHost, isDebrid)
        urlCache[rawUrl] = probeReport
        return probeReport
    }

    private suspend fun probeHeadersAndRedirects(
        startUrl: String,
        initialHost: String,
        isDebrid: Boolean,
    ): StreamSafetyReport {
        var currentUrl = startUrl
        var hops = 0
        var crossDomainRedirect = false

        try {
            while (hops < 3) {
                val response = httpRequestRaw(
                    method = "HEAD",
                    url = currentUrl,
                    headers = mapOf("User-Agent" to "Nuvio/1.0"),
                    body = "",
                    followRedirects = false,
                    maxResponseBodyBytes = 4096,
                )

                if (response.status in 300..399) {
                    val location = response.headers.entries
                        .firstOrNull { it.key.equals("location", ignoreCase = true) }
                        ?.value
                        ?.trim()
                        .orEmpty()
                    if (location.isEmpty()) break

                    val nextUrl = resolveRedirectUrl(currentUrl, location)
                    val lowerNext = nextUrl.lowercase()
                    if (lowerNext.startsWith("http://")) {
                        return StreamSafetyReport(
                            level = StreamSafetyLevel.CAUTION,
                            badgeText = "Caution • HTTP Downgrade",
                            detailText = "HTTPS link redirects to an unencrypted HTTP server",
                        )
                    }
                    val nextClean = lowerNext.substringBefore('?').substringBefore('#')
                    if (DANGEROUS_EXTENSIONS.any { nextClean.endsWith(it) }) {
                        return StreamSafetyReport(
                            level = StreamSafetyLevel.DANGER,
                            badgeText = "Danger • Redirects to APK/EXE",
                            detailText = "Stream redirects to an executable download",
                        )
                    }
                    val nextHost = extractHost(nextUrl)
                    if (nextHost.isNotEmpty() && initialHost.isNotEmpty() &&
                        !nextHost.equals(initialHost, ignoreCase = true)
                    ) {
                        crossDomainRedirect = true
                        if (isHostFlaggedByUrlhaus(nextHost)) {
                            return StreamSafetyReport(
                                level = StreamSafetyLevel.DANGER,
                                badgeText = "Danger • Malicious Redirect",
                                detailText = "Redirects to flagged malware domain ($nextHost)",
                            )
                        }
                    }
                    currentUrl = nextUrl
                    hops++
                    continue
                }

                val contentType = response.headers.entries
                    .firstOrNull { it.key.equals("content-type", ignoreCase = true) }
                    ?.value
                    ?.substringBefore(';')
                    ?.trim()
                    ?.lowercase()
                    .orEmpty()

                if (contentType == "application/vnd.android.package-archive" ||
                    contentType == "application/x-msdownload"
                ) {
                    return StreamSafetyReport(
                        level = StreamSafetyLevel.DANGER,
                        badgeText = "Danger • Malware Payload",
                        detailText = "Server returned an installer MIME type ($contentType)",
                    )
                }

                if (contentType.startsWith("text/html") && response.status in 200..299) {
                    return StreamSafetyReport(
                        level = StreamSafetyLevel.CAUTION,
                        badgeText = "Caution • HTML Webpage",
                        detailText = "Link returned a webpage instead of a direct video stream",
                    )
                }

                val validMedia = contentType.isEmpty() ||
                    VIDEO_MIME_PREFIXES.any { contentType.startsWith(it) }

                if (crossDomainRedirect && !isDebrid) {
                    return StreamSafetyReport(
                        level = StreamSafetyLevel.CAUTION,
                        badgeText = "Caution • External Redirect",
                        detailText = "Redirects across domains ($hops hop${if (hops > 1) "s" else ""}) over HTTPS",
                    )
                }

                if (validMedia) {
                    val sourceLabel = if (isDebrid) "Safe • Debrid HTTPS" else "Safe • Verified HTTPS"
                    val mediaNote = if (contentType.isNotEmpty()) " ($contentType)" else ""
                    return StreamSafetyReport(
                        level = StreamSafetyLevel.SAFE,
                        badgeText = sourceLabel,
                        detailText = "Encrypted stream$mediaNote • Host clean",
                    )
                }

                return StreamSafetyReport(
                    level = StreamSafetyLevel.SAFE,
                    badgeText = "Safe • HTTPS",
                    detailText = "Encrypted host clean (HTTP ${response.status})",
                )
            }
        } catch (_: Exception) {
            // Fall back to host-level HTTPS verdict if HEAD is blocked by CDN
        }

        return StreamSafetyReport(
            level = StreamSafetyLevel.SAFE,
            badgeText = if (isDebrid) "Safe • Debrid HTTPS" else "Safe • HTTPS",
            detailText = "Encrypted HTTPS connection • Host not flagged",
        )
    }

    private suspend fun isHostFlaggedByUrlhaus(host: String): Boolean {
        val key = host.lowercase()
        hostMalwareCache[key]?.let { return it }
        val flagged = try {
            val response = httpRequestRaw(
                method = "POST",
                url = "https://urlhaus-api.abuse.ch/v1/host/",
                headers = mapOf("Content-Type" to "application/x-www-form-urlencoded"),
                body = "host=$key",
                followRedirects = true,
                maxResponseBodyBytes = 16384,
            )
            response.status == 200 && response.body.contains(""" "query_status":"ok" """.trim())
        } catch (_: Exception) {
            false
        }
        hostMalwareCache[key] = flagged
        return flagged
    }

    private fun extractHost(url: String): String {
        val afterScheme = url.substringAfter("://", "")
        if (afterScheme.isEmpty()) return ""
        return afterScheme
            .substringBefore('/')
            .substringBefore('?')
            .substringBefore('#')
            .substringAfterLast('@')
            .substringBefore(':')
            .trim()
    }

    private fun resolveRedirectUrl(baseUrl: String, location: String): String {
        if (location.startsWith("http://", ignoreCase = true) ||
            location.startsWith("https://", ignoreCase = true)
        ) {
            return location
        }
        val scheme = baseUrl.substringBefore("://", "https")
        val host = extractHost(baseUrl)
        return if (location.startsWith("/")) {
            "$scheme://$host$location"
        } else {
            val baseDir = baseUrl.substringBeforeLast('/')
            "$baseDir/$location"
        }
    }
}
