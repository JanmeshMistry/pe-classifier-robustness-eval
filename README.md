# PE Sentinel

A browser-based inspector for Windows Portable Executable files. Drop a file onto the scanner or choose **Try an example** to inspect a synthetic, non-executable fixture.

[Deploy on Vercel](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2FJanmeshMistry%2Fpe-classifier-robustness-eval)

## What happens during a scan

A dedicated Web Worker reads each file locally. It checks header and section bounds, computes SHA-256, and reports machine type, section permissions and entropy. Select a row to see the reasons behind its score. Batch mode accepts up to 20 files of up to 64 MiB each. A new scan replaces the current batch.

Export a batch as JSON or CSV, or open an individual report and choose Print / Save PDF. History is off by default. If enabled, the latest 30 reports, including names and hashes, are saved to browser storage on that origin. Clear history on shared computers. Exported reports can contain sensitive metadata.

### Interpreting the score

The [rule definitions](public/engine.mjs) assign a fixed weight to each matching structural observation. Low covers 0–19, Review covers 20–49 and High starts at 50. The score is a manual review priority. It has no statistical calibration. Legitimate packers, compressed resources and old software may trigger flags. A low score cannot establish safety.

This parser supports a subset of PE32 and PE32+ images. It rejects overlapping raw sections and does not verify signatures, run software, query reputation services or determine whether a file contains malware. Use benign files for demonstrations.

## Run locally

Use a current Node.js version (tested with Node 24). No package installation is needed.

    node --test
    node serve.mjs

Open http://127.0.0.1:4173 in a modern browser. Web Crypto requires localhost or HTTPS. Serving over HTTP on a LAN address or opening the HTML directly may prevent scanning.

## Deploy

Import the GitHub repository at [Vercel New Project](https://vercel.com/new). Select **Other**, keep the root at the repository root, leave build and install commands empty, and use the committed output directory `public`. No environment variables, database, server functions or external API keys are needed. The preview server is for local development only.

The [Hobby plan](https://vercel.com/docs/plans/hobby) is for personal, non-commercial projects within its usage limits. Hosting receives ordinary requests for static assets. File data stays inside the browser. The [deployment configuration](vercel.json) restricts network connections and framing.

## Background

Inspired by the static inspection use case of [Byte-Brain](https://github.com/Shrey42-dot/Byte-Brain) by Shrey Pandey (Shrey42-dot). PE Sentinel uses an independent JavaScript parser and rules. No Byte-Brain source, executable samples, models or training data are bundled. See Microsoft's [PE format reference](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) for the underlying structures.
