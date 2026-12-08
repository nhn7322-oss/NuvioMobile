package com.nuvio.app.features.player.skip

import com.nuvio.app.features.addons.httpGetText
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull

internal object ExplicitSkipProvider {

    // Optional: Replace with your own GitHub raw repo URL if you host custom .json or .skp files
    // Expected paths:
    //   Movies:   $COMMUNITY_RAW_BASE_URL/movies/{imdbId}.json  (or .skp)
    //   Episodes: $COMMUNITY_RAW_BASE_URL/series/{imdbId}/s{season}e{episode}.json  (or .skp)
    private const val COMMUNITY_RAW_BASE_URL = ""

    // Public community timestamp endpoints queried by IMDb ID
    private const val SKIPIT_API_BASE = "https://api.skipit.lol/v1/segments"

    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    private val EXPLICIT_TAGS = setOf(
        "explicit", "sex", "sexual", "nudity", "nsfw", "intimacy", "erotic"
    )

    suspend fun fetchMovieIntervals(imdbId: String): List<SkipInterval> {
        val cleanId = imdbId.trim()
        if (cleanId.isEmpty()) return emptyList()

        val rawBase = COMMUNITY_RAW_BASE_URL.trimEnd('/')
        if (rawBase.isNotEmpty()) {
            fetchFromUrl("$rawBase/movies/$cleanId.json")?.let { if (it.isNotEmpty()) return it }
            fetchSkpFromUrl("$rawBase/movies/$cleanId.skp")?.let { if (it.isNotEmpty()) return it }
        }

        fetchFromUrl("$SKIPIT_API_BASE?imdb_id=$cleanId")?.let { if (it.isNotEmpty()) return it }
        return emptyList()
    }

    suspend fun fetchEpisodeIntervals(imdbId: String, season: Int, episode: Int): List<SkipInterval> {
        val cleanId = imdbId.trim()
        if (cleanId.isEmpty()) return emptyList()

        val rawBase = COMMUNITY_RAW_BASE_URL.trimEnd('/')
        if (rawBase.isNotEmpty()) {
            val epTag = "s${season}e${episode}"
            fetchFromUrl("$rawBase/series/$cleanId/$epTag.json")?.let { if (it.isNotEmpty()) return it }
            fetchSkpFromUrl("$rawBase/series/$cleanId/$epTag.skp")?.let { if (it.isNotEmpty()) return it }
        }

        fetchFromUrl("$SKIPIT_API_BASE?imdb_id=$cleanId&season=$season&episode=$episode")
            ?.let { if (it.isNotEmpty()) return it }
        return emptyList()
    }

    private suspend fun fetchFromUrl(url: String): List<SkipInterval>? {
        return try {
            val text = httpGetText(url)
            parseExplicitJson(text)
        } catch (_: Exception) {
            null
        }
    }

    private suspend fun fetchSkpFromUrl(url: String): List<SkipInterval>? {
        return try {
            val text = httpGetText(url)
            parseVideoSkipSkp(text)
        } catch (_: Exception) {
            null
        }
    }

    internal fun parseExplicitJson(rawText: String): List<SkipInterval> {
        val root = runCatching { json.parseToJsonElement(rawText) }.getOrNull() ?: return emptyList()
        val array: JsonArray = when (root) {
            is JsonArray -> root
            is JsonObject -> {
                root["segments"] as? JsonArray
                    ?: root["intervals"] as? JsonArray
                    ?: root["skips"] as? JsonArray
                    ?: root["results"] as? JsonArray
                    ?: return emptyList()
            }
            else -> return emptyList()
        }

        val parsed = array.mapNotNull { element ->
            val obj = element as? JsonObject ?: return@mapNotNull null
            val target = (obj["interval"] as? JsonObject) ?: obj

            val category = listOf("type", "category", "label", "tag", "skipType")
                .firstNotNullOfOrNull { key -> obj[key]?.jsonPrimitive?.content }
                ?.trim()
                ?.lowercase()

            if (category != null && EXPLICIT_TAGS.none { tag -> category.contains(tag) }) {
                return@mapNotNull null
            }

            val start = extractSeconds(target, listOf("start", "startTime", "start_sec", "startSec"), listOf("start_ms", "startMs"))
                ?: return@mapNotNull null
            val end = extractSeconds(target, listOf("end", "endTime", "end_sec", "endSec"), listOf("end_ms", "endMs"))
                ?: return@mapNotNull null

            if (!start.isFinite() || !end.isFinite() || start < 0.0 || end <= start) return@mapNotNull null
            SkipInterval(startTime = start, endTime = end, type = "explicit", provider = "community-explicit")
        }

        return mergeOverlapping(parsed)
    }

    internal fun parseVideoSkipSkp(skpText: String): List<SkipInterval> {
        val lines = skpText.lines()
        val parsed = mutableListOf<SkipInterval>()
        var i = 0
        while (i < lines.size) {
            val line = lines[i].trim()
            if ("-->" in line) {
                val parts = line.split("-->")
                if (parts.size == 2) {
                    val start = parseTimestampToSeconds(parts[0].trim())
                    val end = parseTimestampToSeconds(parts[1].trim())
                    val metaLines = mutableListOf<String>()
                    var j = i + 1
                    while (j < lines.size && lines[j].isNotBlank() && "-->" !in lines[j]) {
                        metaLines.add(lines[j].trim().lowercase())
                        j++
                    }
                    val meta = metaLines.joinToString(" ")
                    val isExplicit = meta.isBlank() || EXPLICIT_TAGS.any { tag -> tag in meta }
                    if (isExplicit && start != null && end != null && end > start && start >= 0.0) {
                        parsed.add(
                            SkipInterval(
                                startTime = start,
                                endTime = end,
                                type = "explicit",
                                provider = "videoskip"
                            )
                        )
                    }
                    i = j
                    continue
                }
            }
            i++
        }
        return mergeOverlapping(parsed)
    }

    private fun extractSeconds(obj: JsonObject, secKeys: List<String>, msKeys: List<String>): Double? {
        for (key in secKeys) {
            val v = obj[key]?.jsonPrimitive?.doubleOrNull
            if (v != null) return v
        }
        for (key in msKeys) {
            val ms = obj[key]?.jsonPrimitive?.longOrNull
            if (ms != null) return ms / 1000.0
        }
        return null
    }

    private fun parseTimestampToSeconds(ts: String): Double? {
        val clean = ts.replace(',', '.')
        val parts = clean.split(':')
        return try {
            when (parts.size) {
                3 -> parts[0].toDouble() * 3600.0 + parts[1].toDouble() * 60.0 + parts[2].toDouble()
                2 -> parts[0].toDouble() * 60.0 + parts[1].toDouble()
                1 -> parts[0].toDouble()
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun mergeOverlapping(intervals: List<SkipInterval>): List<SkipInterval> {
        if (intervals.size <= 1) return intervals
        val sorted = intervals.sortedBy { it.startTime }
        val merged = mutableListOf(sorted.first())
        for (current in sorted.drop(1)) {
            val last = merged.last()
            if (current.startTime <= last.endTime + 1.5) {
                merged[merged.lastIndex] = last.copy(endTime = maxOf(last.endTime, current.endTime))
            } else {
                merged.add(current)
            }
        }
        return merged
    }
}
