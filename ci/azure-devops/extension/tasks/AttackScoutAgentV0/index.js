// Azure Pipelines task for attackscout-agent. No dependency: the agent
// passes the inputs as INPUT_<NAME> variables and reads the result from
// ##vso logging commands.
"use strict";

const { spawnSync } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

const REPO = "https://github.com/AttackScout/attackscout-agent/releases/download";

function input(name, def) {
  const v = process.env["INPUT_" + name.toUpperCase()];
  return v === undefined || v === "" ? def : v;
}

function fail(msg) {
  console.log("##vso[task.logissue type=error]" + msg);
  console.log("##vso[task.complete result=Failed;]" + msg);
  process.exit(1);
}

async function get(url) {
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) {
    throw new Error(url + ": HTTP " + res.status);
  }
  return Buffer.from(await res.arrayBuffer());
}

function target() {
  const osName = { linux: "linux", darwin: "darwin", win32: "windows" }[process.platform];
  const arch = { x64: "amd64", arm64: "arm64" }[process.arch];
  if (!osName || !arch) {
    fail("unsupported agent: " + process.platform + "/" + process.arch);
  }
  return { osName, arch, ext: osName === "windows" ? "zip" : "tar.gz" };
}

async function install(version) {
  const t = target();
  const name = `attackscout-agent_${version}_${t.osName}_${t.arch}.${t.ext}`;
  const base = `${REPO}/v${version}`;
  const dir = path.join(process.env.AGENT_TEMPDIRECTORY || os.tmpdir(), "attackscout-agent-" + version);
  fs.mkdirSync(dir, { recursive: true });
  const archive = await get(`${base}/${name}`);
  const sums = (await get(`${base}/checksums.txt`)).toString("utf8");
  const want = sums.split("\n").map((l) => l.trim().split(/\s+/)).find((p) => p[1] === name);
  const got = crypto.createHash("sha256").update(archive).digest("hex");
  if (!want || want[0] !== got) {
    fail("checksum mismatch for " + name);
  }
  const file = path.join(dir, name);
  fs.writeFileSync(file, archive);
  // tar reads .tar.gz everywhere and .zip on Windows (bsdtar)
  const r = spawnSync("tar", ["-xf", file, "-C", dir], { stdio: "inherit" });
  if (r.status !== 0) {
    fail("cannot extract " + name);
  }
  return path.join(dir, t.osName === "windows" ? "attackscout-agent.exe" : "attackscout-agent");
}

function run(bin, args) {
  console.log("> attackscout-agent " + args.join(" "));
  const r = spawnSync(bin, args, { stdio: "inherit" });
  return r.status === null ? 2 : r.status;
}

// update downloads the databases and returns what the tool said.
function update(bin, eco) {
  console.log("> attackscout-agent db update --ecosystems " + eco);
  const r = spawnSync(bin, ["db", "update", "--ecosystems", eco], { encoding: "utf8", maxBuffer: 1 << 26 });
  const out = (r.stdout || "") + (r.stderr || "");
  console.log(out);
  return out.split(/\r?\n/);
}

// missing lists the sources of vulnerabilities that are not there. The dates of
// end of life and the EPSS scores are not among them: the tool has its own
// dates, and works without the scores.
function missing(lines, eco) {
  return [...eco.split(","), "CISA KEV"].map((s) => s.trim()).filter((s) => s !== "")
    .filter((s) => !lines.some((l) => l.startsWith(s + ": ok") || l.startsWith(s + ": ") && / records of \d+ cannot be read/.test(l)));
}

// repository: since 0.3.4, the tool can be told that this is a checkout.
function repository(bin) {
  const r = spawnSync(bin, ["help"], { encoding: "utf8" });
  return (r.stdout || "").includes("--repository") ? ["--repository"] : [];
}

function split(s) {
  return (s.match(/(?:[^\s"]+|"[^"]*")+/g) || []).map((a) => a.replace(/^"|"$/g, ""));
}

async function main() {
  const version = input("version", "0.3.4").replace(/^v/, "");
  const target = input("path", process.env.BUILD_SOURCESDIRECTORY || ".");
  const failOn = input("failOn", "high");
  const extra = split(input("args", ""));
  const sarifDir = input("sarifDir", path.join(process.env.BUILD_ARTIFACTSTAGINGDIRECTORY || ".", "CodeAnalysisLogs"));
  const bin = await install(version);

  if (input("dbUpdate", "true") === "true") {
    // not the database of the agent's own distribution: its packages are not scanned
    const eco = input("ecosystems", "npm,Packagist,PyPI,NuGet,Go,RubyGems,Maven");
    // the second try downloads only what is missing
    let absent = missing(update(bin, eco), eco);
    if (absent.length > 0) {
      absent = missing(update(bin, eco), eco);
    }
    if (absent.length > 0) {
      fail(`attackscout-agent could not download: ${absent.join(", ")}. Nothing was scanned: without this data, the scan would find no vulnerability, whatever the project contains`);
      return;
    }
  }

  fs.mkdirSync(sarifDir, { recursive: true });
  const sarif = path.join(sarifDir, "attackscout-agent.sarif");
  // an empty --sysroot: the packages of the build agent are not the ones of the project
  const common = [...repository(bin), "--sysroot", "", "--root", target, "--project", target, ...extra];
  run(bin, ["scan", ...common, "--format", "sarif", "--output", sarif]);
  console.log(`##vso[artifact.upload containerfolder=CodeAnalysisLogs;artifactname=CodeAnalysisLogs]${sarif}`);
  const code = run(bin, ["scan", ...common, "--fail-on", failOn, "--no-audit-link"]);
  if (code === 1) {
    fail(`attackscout-agent found at least one ${failOn} finding`);
  } else if (code !== 0) {
    fail("attackscout-agent failed with code " + code);
  }
  console.log("##vso[task.complete result=Succeeded;]done");
}

main().catch((e) => fail(e.message));
