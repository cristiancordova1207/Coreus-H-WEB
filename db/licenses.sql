-- Licencias de Coreus (D1). Las keys NO se guardan en claro: kh = sha256(LIC_PEPPER + key normalizada).
CREATE TABLE IF NOT EXISTS keys (
  kh TEXT PRIMARY KEY,
  hint TEXT NOT NULL,                 -- últimos 5 caracteres, para reconocerla en la lista
  product TEXT NOT NULL,              -- hwid | crosshair | scope | cursor | suite
  plan TEXT NOT NULL,                 -- day | week | month | lifetime
  secs INTEGER,                       -- duración desde la primera activación (NULL = lifetime)
  created INTEGER NOT NULL,
  activated INTEGER,
  expires INTEGER,
  hwid TEXT,                          -- PC al que quedó atada (hash)
  status TEXT NOT NULL DEFAULT 'active',  -- active | revoked
  note TEXT,
  order_id TEXT,                      -- para el pago con Binance más adelante
  last_seen INTEGER, last_ip TEXT, uses INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS attempts (ip TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS attempts_ip ON attempts(ip, ts);
CREATE TABLE IF NOT EXISTS events (ts INTEGER NOT NULL, kh TEXT, ip TEXT, kind TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS builds (product TEXT NOT NULL, sha TEXT NOT NULL, added INTEGER, PRIMARY KEY (product, sha));
