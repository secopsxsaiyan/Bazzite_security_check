// Property-based fuzz test of the pure text helpers in ui/qml/util.mjs.
// Run: npm ci --ignore-scripts && npm run fuzz (CI does). Needs Node 22.12
// or newer: fast-check 5 is an ES module, loaded here with require().
"use strict"

const fc = require("fast-check")
const path = require("node:path")
const url = require("node:url")

const RUNS = { numRuns: 2000 }

// Strings built from pieces of markup and entities, so that tags, entities
// and the edge cases between them come up far more often than at random.
const FRAGMENTS = ["<", ">", "&", ";", "#", "#x3c", "#60", "#x", "x", "3c", "60",
    "/", "script", "amp", "lt", "gt", "nbsp", "quot", "br", "p", "b", "=", "\"",
    " ", "\n", "\t", "\u00a0", "\u2028", "a", "1"]
const markup = fc.array(fc.constantFrom(...FRAGMENTS), { maxLength: 40 }).map((a) => a.join(""))
const anyText = fc.oneof(fc.string(), fc.string({ unit: "binary" }), markup)
const noAmp = anyText.map((s) => s.replace(/&/g, ""))

const ws2 = /\s\s/

async function main() {
    const util = await import(url.pathToFileURL(path.join(__dirname, "../../ui/qml/util.mjs")).href)
    let n = 0
    async function check(name, prop) {
        try {
            await fc.assert(prop, RUNS)
        } catch (e) {
            console.error("fuzz: property failed: " + name + "\n" + (e && e.message ? e.message : e))
            process.exit(1)
        }
        n++
    }

    // plain(): never throws; no space at either end, no run of spaces.
    await check("plain is trimmed and has single spaces", fc.property(anyText, (s) => {
        const r = util.plain(s)
        return typeof r === "string" && r === r.trim() && !ws2.test(r)
    }))

    // A "<" or ">" in the result can only come from an entity (&lt; is the
    // text "<", by design), so without "&" none is left: no tag survives.
    await check("plain leaves no < or > without entities", fc.property(noAmp, (s) => {
        return !/[<>]/.test(util.plain(s))
    }))

    // Without "&", plain() of its own output changes nothing.
    await check("plain is idempotent without &", fc.property(noAmp, (s) => {
        const r = util.plain(s)
        return util.plain(r) === r
    }))

    // esc() output has no markup characters, and plain() reads it back as
    // the original text (spaces collapsed): entities decode in one pass.
    await check("plain(esc(x)) is x", fc.property(anyText, (s) => {
        const e = util.esc(s)
        return !/[<>]/.test(e) && util.plain(e) === s.replace(/\s+/g, " ").trim()
    }))

    // fill(): never throws, for any template and values.
    const value = fc.oneof(anyText, fc.integer(), fc.constant(null), fc.constant(undefined))
    await check("fill never throws", fc.property(anyText, fc.array(value, { maxLength: 12 }), (t, v) => {
        return typeof util.fill(t, v) === "string"
    }))

    // Each %N is replaced by value N, and text inside a value (such as
    // "%1") is never expanded again. The template's own text has no "%".
    const piece = anyText.map((s) => s.replace(/%/g, ""))
    const valueWithMarks = fc.oneof(anyText, fc.constantFrom("%1", "%2", "%9", "%%1", "a%1b"))
    await check("fill replaces each %N once", fc.property(
        fc.array(valueWithMarks, { minLength: 1, maxLength: 9 }),
        fc.array(fc.tuple(piece, fc.nat()), { maxLength: 12 }),
        piece,
        (values, parts, tail) => {
            let template = "", expected = ""
            for (const [text, k] of parts) {
                const i = k % values.length
                template += text + "%" + (i + 1)
                expected += text + values[i]
            }
            return util.fill(template + tail, values) === expected + tail
        }))

    // reflow() only joins lines: never more lines than it was given, and
    // the words stay the same, in the same order.
    await check("reflow keeps the words", fc.property(anyText, (s) => {
        const r = util.reflow(s)
        const words = (x) => x.split(/\s+/).filter(Boolean).join(" ")
        return r.split("\n").length <= s.split("\n").length && words(r) === words(s)
    }))

    console.log("fuzz: " + n + " properties ok")
}

main().catch((e) => {
    console.error("fuzz: " + (e && e.stack ? e.stack : e))
    process.exit(1)
})
