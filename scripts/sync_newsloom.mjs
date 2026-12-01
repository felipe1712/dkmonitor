import { DatabaseSync } from "node:sqlite";
import { existsSync } from "node:fs";
import pg from "pg";

const dbPath = process.env.NEWSLOOM_DB || process.env.SN_DB || "/app/.cache/studio.sqlite";
const pgUrl = process.env.DATABASE_URL;

if (!pgUrl) {
  console.error("Falta DATABASE_URL");
  process.exit(1);
}
if (!existsSync(dbPath)) {
  console.log(`SQLite aun no existe en ${dbPath}; omitiendo ciclo.`);
  process.exit(0);
}

const CYBER_KEYWORDS = [
  "ransomware", "breach", "brecha", "filtracion", "filtración", "fuga de datos",
  "ciberataque", "cyberattack", "cyber", "ciberseguridad", "cybersecurity",
  "malware", "phishing", "vulnerabilidad", "cve-", "zero-day", "0-day",
  "data leak", "infosec", "hackeo", "hacked", "hacker", "ddos",
  "credenciales", "credential", "extortion", "lockbit", "akira", "ransomhub",
  "play", "medusa", "qilin", "cert", "csirt", "exploit", "backdoor", "trojan"
];

function esCiberseguridad(titulo, resumen, cuerpo) {
  const texto = `${titulo || ""} ${resumen || ""} ${cuerpo || ""}`.toLowerCase();
  return CYBER_KEYWORDS.some((kw) => texto.includes(kw));
}

const sqlite = new DatabaseSync(dbPath, { readOnly: true });
const items = sqlite
  .prepare(
    `SELECT r.id, r.title, r.summary, COALESCE(r.full_text, r.content, r.summary, r.title) AS cuerpo,
            COALESCE(s.name, 'Newsloom') AS fuente_nombre, r.url,
            COALESCE(r.published_at, r.fetched_at) AS publicada_en
     FROM raw_items r
     LEFT JOIN sources s ON s.id = r.source_id
     ORDER BY r.fetched_at DESC
     LIMIT 300`
  )
  .all();

const client = new pg.Client({ connectionString: pgUrl });
await client.connect();

let insertadas = 0;
let filtradas = 0;
for (const it of items) {
  if (!esCiberseguridad(it.title, it.summary, it.cuerpo)) {
    filtradas += 1;
    continue;
  }
  const res = await client.query(
    `INSERT INTO noticias.historia (newsloom_id, titulo, resumen, cuerpo, fuente_nombre, fuente_url, publicada_en)
     VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz)
     ON CONFLICT (newsloom_id) DO NOTHING`,
    [
      it.id,
      it.title,
      it.summary ?? null,
      it.cuerpo,
      it.fuente_nombre,
      it.url,
      it.publicada_en,
    ]
  );
  insertadas += res.rowCount ?? 0;
}

await client.end();
console.log(`Sincronizadas ${insertadas} historias de ciberseguridad (${filtradas} notas generales omitidas)`);
