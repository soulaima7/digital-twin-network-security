#!/usr/bin/env python3
"""Genere contactpoints.yml a partir du modele et des variables de monitoring/.env.

Telegram est toujours requis. L'e-mail de secours est OPTIONNEL : s'il n'est pas
configure (ALERT_EMAIL vide ou laisse a la valeur d'exemple), le bloc e-mail du
modele est retire et seul Telegram reste actif (cahier des charges 4.5 : Telegram
OU e-mail). Pour que l'e-mail parte, il faut aussi renseigner GF_SMTP_* dans
monitoring/.env (lues directement par Grafana via env_file).
"""
import os
import sys

src, dst = sys.argv[1], sys.argv[2]
text = open(src).read()

# --- Telegram (obligatoire) ---
for key in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
    value = os.environ.get(key, "")
    if not value or value.startswith("123456789"):
        sys.exit(f"ERREUR : {key} manquant ou laisse a la valeur d'exemple dans monitoring/.env")
    text = text.replace("${" + key + "}", value)

# --- E-mail (optionnel) ---
email = os.environ.get("ALERT_EMAIL", "").strip()
email_ok = bool(email) and "@" in email and not email.lower().startswith("admin@example")

out_lines, skipping = [], False
for line in text.splitlines(keepends=True):
    marker = line.strip()
    if marker == "# EMAIL_START":
        skipping = not email_ok          # si pas d'e-mail : on saute le bloc
        continue                          # dans les deux cas on retire le marqueur
    if marker == "# EMAIL_END":
        skipping = False
        continue
    if skipping:
        continue
    out_lines.append(line)
text = "".join(out_lines)

if email_ok:
    text = text.replace("${ALERT_EMAIL}", email)
    print(f"[alerting] e-mail de secours active -> {email}")
    if os.environ.get("GF_SMTP_ENABLED", "false").lower() != "true":
        print("[alerting] ATTENTION : GF_SMTP_ENABLED != true dans monitoring/.env "
              "-> Grafana n'enverra pas l'e-mail tant que le SMTP n'est pas active")
else:
    print("[alerting] e-mail non configure : Telegram seul (renseigner ALERT_EMAIL pour l'activer)")

open(dst, "w").write(text)
print(f"[alerting] {dst} genere")
