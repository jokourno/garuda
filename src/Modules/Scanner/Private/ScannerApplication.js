process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

const fs = require("node:fs/promises");
const net = require("node:net");

const TIMEOUT_MS = 2000;
const MAX_CONCURRENCY = 50;
const MAX_BANNER_LENGTH = 200;
const HTTP_PORTS = new Set([80, 8080, 443, 8443]);
const HTTPS_PORTS = new Set([443, 8443]);

function sanitizeBanner(raw) {
    if (!raw) return "";
    const cleaned = String(raw)
        .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
        .replace(/[\x00-\x1f\x7f-\x9f]/g, " ")
        .replace(/\s+/g, " ")
        .trim();

    if (cleaned.length > MAX_BANNER_LENGTH) {
        return `${cleaned.slice(0, MAX_BANNER_LENGTH)}...`;
    }
    return cleaned;
}

function formatUrlHost(host) {
    const trimmed = String(host || "").trim();
    if (trimmed.includes(":") && !trimmed.startsWith("[")) {
        return `[${trimmed}]`;
    }
    return trimmed;
}

async function probeHttp(item) {
    const port = Number(item.Port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return "No Banner / Timeout";
    }

    const protocol = HTTPS_PORTS.has(port) ? "https" : "http";
    const url = `${protocol}://${formatUrlHost(item.Host)}:${port}/`;

    const controller = new AbortController();
    let timer = null;

    const timeoutPromise = new Promise((_, reject) => {
        timer = setTimeout(() => {
            controller.abort();
            reject(new Error("Timeout"));
        }, TIMEOUT_MS);
    });

    try {
        const fetchPromise = fetch(url, {
            method: "HEAD",
            headers: { "User-Agent": "Garuda/1.0" },
            redirect: "manual",
            signal: controller.signal
        });
        fetchPromise.catch(() => {});

        const response = await Promise.race([fetchPromise, timeoutPromise]);

        const statusText = response.statusText ? ` ${sanitizeBanner(response.statusText)}` : "";
        const serverHeader = response.headers ? response.headers.get("server") : null;
        const cleanServer = serverHeader ? sanitizeBanner(serverHeader) : "";
        const serverInfo = cleanServer ? ` (${cleanServer})` : "";

        return sanitizeBanner(`HTTP/1.1 ${response.status}${statusText}${serverInfo}`) || "No Banner / Timeout";
    } catch (_) {
        return "No Banner / Timeout";
    } finally {
        if (timer) clearTimeout(timer);
    }
}

function probeTcpBanner(item) {
    return new Promise((resolve) => {
        const host = String(item.Host || "").trim();
        const port = Number(item.Port);
        if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
            resolve("No Banner / Timeout");
            return;
        }

        let socket = null;
        let timer = null;
        let settled = false;

        const finish = (banner) => {
            if (settled) return;
            settled = true;
            if (timer) clearTimeout(timer);
            if (socket && !socket.destroyed) {
                try { socket.destroy(); } catch (_) {}
            }
            resolve(banner);
        };

        timer = setTimeout(() => {
            finish("No Banner / Timeout");
        }, TIMEOUT_MS);

        try {
            socket = net.connect({ host: host, port: port }, () => {
                if (settled) return;
                clearTimeout(timer);
                timer = setTimeout(() => {
                    finish("No Banner / Timeout");
                }, TIMEOUT_MS);
            });

            socket.on("data", (chunk) => {
                const rawText = Buffer.from(chunk).toString("utf8");
                const firstLine = rawText.split(/\r?\n/)[0];
                const cleanLine = sanitizeBanner(firstLine);
                finish(cleanLine || "No Banner / Timeout");
            });

            socket.on("error", (err) => {
                const msg = sanitizeBanner(err && err.message ? err.message : String(err));
                finish(msg.includes("Timeout") ? "No Banner / Timeout" : `Error: ${msg}`);
            });

            socket.on("end", () => finish("No Banner / Timeout"));
            socket.on("close", () => finish("No Banner / Timeout"));
        } catch (err) {
            const msg = sanitizeBanner(err && err.message ? err.message : String(err));
            finish(`Error: ${msg}`);
        }
    });
}

async function probeL7(item) {
    const port = Number(item.Port);
    const banner = HTTP_PORTS.has(port) ? await probeHttp(item) : await probeTcpBanner(item);

    return {
        Host: item.Host,
        Port: item.Port,
        L4_Service: item.L4_Service,
        L7_Banner: banner
    };
}

async function runWithConcurrency(items, limit, workerFn) {
    const results = new Array(items.length);
    let index = 0;

    async function worker() {
        while (index < items.length) {
            const currentIndex = index++;
            results[currentIndex] = await workerFn(items[currentIndex]);
        }
    }

    const workers = Array.from(
        { length: Math.min(limit, items.length) },
        () => worker()
    );
    await Promise.all(workers);
    return results;
}

async function main() {
    const args = process.argv.slice(2);
    let exitCode = 0;

    try {
        if (args.length === 0) {
            console.log("[]");
            return;
        }

        const rawInput = await fs.readFile(args[0], "utf8");
        const inputData = rawInput.replace(/^\uFEFF/, "");
        if (!inputData.trim()) {
            console.log("[]");
            return;
        }

        const openPorts = JSON.parse(inputData);
        if (!Array.isArray(openPorts)) {
            throw new Error("Input payload must be a JSON array.");
        }

        if (openPorts.length === 0) {
            console.log("[]");
            return;
        }

        const results = await runWithConcurrency(openPorts, MAX_CONCURRENCY, probeL7);
        const validResults = results.filter((r) => r.L7_Banner !== "No Banner / Timeout");

        console.log(JSON.stringify(validResults));
    } catch (err) {
        exitCode = 1;
        console.error(err && err.message ? err.message : String(err));
    } finally {
        process.exit(exitCode);
    }
}

main();