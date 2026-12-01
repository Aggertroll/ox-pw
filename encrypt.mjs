// Liest die F&E-Tabelle aus der Numbers-Datei, verschlüsselt sie mit einer PIN
// und schreibt data.json (nur verschlüsselte Daten). Klartext wird nie gespeichert.
// Aufruf:  node encrypt.mjs "O PW Kopie.numbers"
import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import readline from "node:readline";

const ITER = 600000;
const file = resolve(process.argv[2] || "O PW Kopie.numbers");

// --- Tabelle aus Numbers lesen (Zellen mit Tab, Zeilen mit Zeilenumbruch) ---
const script = `
on run argv
  tell application "Numbers"
    set d to open POSIX file (item 1 of argv)
    set t to table "Lookup Table" of sheet 1 of d
    set out to ""
    repeat with r in rows of t
      set line_ to ""
      repeat with c in cells of r
        set v to value of c
        if v is missing value then
          set v to ""
        else if class of v is real or class of v is integer then
          if v = (round v rounding down) then
            set v to (v as integer) as text
          else
            set v to v as text
          end if
        else
          set v to v as text
        end if
        set line_ to line_ & v & tab
      end repeat
      set out to out & line_ & linefeed
    end repeat
    close d saving no
    return out
  end tell
end run`;
const raw = execFileSync("osascript", ["-e", script, file], { encoding: "utf8" });
const rows = raw.split("\n").map(l => l.split("\t"));
const start = rows.findIndex(r => r[0].trim() === "F&E");
if (start < 0) throw new Error("Block 'F&E' nicht gefunden");

// table[zeile][spalte]: Zeile = erste Ziffer (0-5), Spalte = zweite Ziffer (0-9)
const table = [];
for (let z = 0; z <= 5; z++) {
  const r = rows[start + 1 + z] || [];
  if (String(r[0]).trim() !== String(z)) throw new Error(`Zeile ${z} nicht wie erwartet`);
  table.push(Array.from({ length: 10 }, (_, s) => (r[1 + s] || "").trim()));
}
const filled = table.flat().filter(Boolean).length;
console.log(`F&E gelesen: ${filled} Einträge.`);

// --- PIN verdeckt abfragen ---
function ask(q) {
  return new Promise(res => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    rl._writeToOutput = s => { if (s.startsWith(q)) process.stdout.write(q); };
    rl.question(q, a => { rl.close(); process.stdout.write("\n"); res(a); });
  });
}
const pin = await ask("PIN: ");
if (pin !== await ask("PIN wiederholen: ")) { console.error("PINs ungleich. Abbruch."); process.exit(1); }
if (!pin) { console.error("Leere PIN. Abbruch."); process.exit(1); }

// --- Verschlüsseln: PBKDF2-SHA256 + AES-GCM (identisch zu index.html) ---
const { subtle } = globalThis.crypto;
const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const base = await subtle.importKey("raw", new TextEncoder().encode(pin), "PBKDF2", false, ["deriveKey"]);
const key = await subtle.deriveKey({ name: "PBKDF2", salt, iterations: ITER, hash: "SHA-256" },
  base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
const ct = await subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(JSON.stringify(table)));
const b64 = u => Buffer.from(u).toString("base64");
writeFileSync(new URL("./data.json", import.meta.url),
  JSON.stringify({ iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)) }) + "\n");
console.log("data.json geschrieben.");
