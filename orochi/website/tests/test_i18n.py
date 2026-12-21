"""Internationalization tests: language switcher, JavaScriptCatalog, Hosts UI, and PO completeness."""

import ast
import json
from pathlib import Path
from uuid import uuid4

import pytest
from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import translation
from guardian.shortcuts import assign_perm

from orochi.website.defaults import DUMP_STATUS_COMPLETED, RESULT_STATUS_SUCCESS, SERVICE_CAPE
from orochi.website.models import Case, Dump, DumpSecret, Evidence, Finding, Host, HostDiff, Result, Service, Value

pytestmark = pytest.mark.django_db

LOCALE_DIR = Path(settings.ROOT_DIR) / "locale" / "it" / "LC_MESSAGES"


def _apply_po_line(current: dict, line: str, active_key: str | None) -> str | None:
    """Apply a single non-empty, non-comment .po line to the current entry dict."""
    if line.startswith("msgid "):
        current["msgid"] = ast.literal_eval(line[6:].strip())
        return "msgid"
    if line.startswith("msgid_plural "):
        current["msgid_plural"] = ast.literal_eval(line[13:].strip())
        return "msgid_plural"
    if line.startswith("msgstr["):
        idx, rest = line.split("]", 1)
        key = idx[7:]
        current["msgstrs"][key] = ast.literal_eval(rest.strip())
        return key
    if line.startswith("msgstr "):
        current["msgstrs"]["0"] = ast.literal_eval(line[7:].strip())
        return "0"
    if line.startswith('"') and active_key is not None:
        fragment = ast.literal_eval(line)
        if active_key in ("msgid", "msgid_plural"):
            current[active_key] += fragment
        else:
            current["msgstrs"][active_key] += fragment
    return active_key


def _parse_po_entries(path: Path) -> list[dict]:
    """Parse gettext entries from a .po file without external dependencies."""
    entries: list[dict] = []
    current: dict | None = None
    active_key: str | None = None

    def flush():
        nonlocal current, active_key
        if current is not None and "msgid" in current:
            entries.append(current)
        current = None
        active_key = None

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            flush()
            continue
        if current is None:
            current = {"fuzzy": False, "msgstrs": {}}
        if line.startswith("#,") and "fuzzy" in line:
            current["fuzzy"] = True
            continue
        if line.startswith("#"):
            continue
        active_key = _apply_po_line(current, line, active_key)

    flush()
    return entries


def _dump(host: Host, owner, name: str, *, risk: int = 20) -> Dump:
    dump = Dump.objects.create(
        operating_system="Windows",
        name=f"{name}_{uuid4().hex[:4]}",
        index=str(uuid4()),
        author=owner,
        host=host,
        upload=SimpleUploadedFile("mem.raw", b"x"),
        risk_score=risk,
    )
    Dump.objects.filter(pk=dump.pk).update(status=DUMP_STATUS_COMPLETED)
    dump.refresh_from_db()
    assign_perm("can_see", owner, dump)
    return dump


def test_language_switcher_cookie_and_html_lang(client, admin):
    url = reverse("website:hosts_list")
    client.force_login(admin)

    en_resp = client.get(url)
    assert en_resp.status_code == 200
    assert '<html lang="en">' in en_resp.content.decode()

    switch_resp = client.post(reverse("set_language"), {"language": "it", "next": url})
    assert switch_resp.status_code == 302
    assert switch_resp.url == url
    assert client.cookies[settings.LANGUAGE_COOKIE_NAME].value == "it"

    it_html = client.get(url).content.decode()
    assert '<html lang="it">' in it_html
    assert "Modalità scura" in it_html
    assert "Segnalibri" in it_html
    assert "Nessun host trovato." in it_html or "Criticità" in it_html

    client.post(reverse("set_language"), {"language": "en", "next": url})
    assert client.cookies[settings.LANGUAGE_COOKIE_NAME].value == "en"
    en_again = client.get(url).content.decode()
    assert '<html lang="en">' in en_again
    assert "Dark Mode" in en_again


def test_accept_language_header_and_fallback(client, admin):
    url = reverse("website:hosts_list")
    client.force_login(admin)

    it_resp = client.get(url, HTTP_ACCEPT_LANGUAGE="it")
    assert it_resp.status_code == 200
    assert '<html lang="it">' in it_resp.content.decode()

    fr_resp = client.get(url, HTTP_ACCEPT_LANGUAGE="fr")
    assert fr_resp.status_code == 200
    assert '<html lang="en">' in fr_resp.content.decode()


def test_unauthenticated_login_page_has_language_switcher(client):
    login_url = reverse("account_login")
    en_html = client.get(login_url).content.decode()
    assert reverse("set_language") in en_html
    assert '<html lang="en">' in en_html

    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"
    it_html = client.get(login_url).content.decode()
    assert '<html lang="it">' in it_html
    assert "Modalità scura" in it_html


def test_javascript_catalog_serves_italian_translations(client):
    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"
    resp = client.get(reverse("javascript-catalog"))
    assert resp.status_code == 200
    body = resp.content.decode()
    assert "django.gettext" in body
    assert "Modalit\\u00e0 scura" in body or "Modalità scura" in body
    assert "Punteggio di rischio" in body
    assert "Vai al Workbench" in body
    assert "Nessun comando corrispondente." in body
    # Block 1C shared & Workbench JS translations
    assert "Nessun task attivo attualmente in esecuzione su Dask." in body
    assert "Nessun dato disponibile nella tabella" in body
    assert "Sposta nel cestino" in body
    assert "Apri Diff Temporale" in body
    assert "Impossibile caricare il contenuto" in body
    assert "Seleziona Cartella Esistente" in body
    assert "Visualizzazione da _START_ a _END_ di _TOTAL_ voci" in body


def test_workbench_index_and_sidebar_translated_in_italian(client, admin):
    client.force_login(admin)
    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"

    html = client.get(reverse("website:index")).content.decode()
    assert '<html lang="it">' in html
    assert "Navigazione" in html
    assert "Workbench pronto" in html
    assert "Filtra dump..." in html
    assert "Filtra plugin..." in html
    assert "Cestino" in html
    assert "Nuovo Caso" in html
    assert "Nuovo Dump" in html


def test_workbench_modals_translated_in_italian(client, admin, dump):
    client.force_login(admin)
    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"

    recycle_html = client.get(reverse("website:recycle_bin")).content.decode()
    assert "Cestino" in recycle_html
    assert "Il cestino è vuoto." in recycle_html

    folder_html = client.get(reverse("website:folder_create")).content.decode()
    assert "Crea Nuova Cartella" in folder_html
    assert "Annulla" in folder_html

    create_html = client.get(reverse("website:index_create")).content.decode()
    assert "Crea Nuovo Indice Dump" in create_html
    assert "Carica file" in create_html

    info_html = client.get(reverse("website:index_info"), {"index": dump.index}).content.decode()
    assert "Sistema Operativo" in info_html
    assert "Punteggio di Rischio" in info_html


def test_workbench_analysis_and_viewers_translated_in_italian(client, admin, dump, plugin, tmp_path, settings):
    settings.MEDIA_ROOT = str(tmp_path)
    assign_perm("can_see", admin, dump)
    result = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    val = Value.objects.create(result=result, value={"PID": 100})
    secret = DumpSecret.objects.create(
        dump=dump,
        category="jwt",
        rule_name="Secret_JWT_Token",
        matched_data="token",
        masked_data="tok...en",
    )
    Service.objects.create(name=SERVICE_CAPE, url="https://cape.local/apiv2", key="token")
    extracted = Path(settings.MEDIA_ROOT) / str(dump.index) / plugin.name / "sample.exe"
    extracted.parent.mkdir(parents=True, exist_ok=True)
    extracted.write_bytes(b"MZ")

    client.force_login(admin)
    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"

    history_html = client.get(
        reverse("website:result_history"), {"indexes[]": dump.index, "plugin": plugin.name}
    ).content.decode()
    assert "Cronologia Esecuzioni" in history_html

    ann_html = client.get(reverse("website:value_annotations", kwargs={"value_id": val.pk})).content.decode()
    assert "Annotazioni riga e note di triage" in ann_html
    assert "Contesto riga:" in ann_html

    promote_html = client.get(
        reverse("website:promote_to_finding"), {"type": "secret", "id": secret.pk}
    ).content.decode()
    assert "Promuovi a Finding del Caso" in promote_html
    assert "Caso di destinazione" in promote_html

    hex_html = client.get(reverse("website:hex_view", kwargs={"index": dump.index})).content.decode()
    assert '<html lang="it">' in hex_html
    assert "Vai a:" in hex_html

    sandbox_html = client.get(
        reverse("website:sandbox_submit"), {"index": dump.index, "path": str(extracted)}
    ).content.decode()
    assert "Invia a Sandbox" in sandbox_html
    assert "Macchina" in sandbox_html


def test_host_detail_translated_in_italian(client, admin):
    host = Host.objects.create(name=f"ws-{uuid4().hex[:6]}", criticality="high")
    before = _dump(host, admin, "before", risk=15)
    after = _dump(host, admin, "after", risk=85)
    HostDiff.objects.create(host=host, dump_before=before, dump_after=after, summary={"new_processes": 2})

    client.force_login(admin)
    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"

    detail_url = reverse("website:host_detail", kwargs={"pk": host.pk})
    html = client.get(detail_url).content.decode()
    assert "2 dump visibili" in html
    assert "Alta" in html
    assert "Punteggio di rischio nel tempo" in html
    assert "+2 processi" in html
    assert "Imposta come Baseline" in html

    post_resp = client.post(detail_url, {"action": "update", "criticality": "medium", "tags": "prod"}, follow=True)
    assert "Host aggiornato." in post_resp.content.decode()


def test_cases_modals_and_detail_translated_in_italian(client, admin, dump):
    assign_perm("can_see", admin, dump)
    case = Case.objects.create(name=f"Case-{uuid4().hex[:6]}", user=admin, description="Audit test")
    evidence = Evidence.objects.create(name="ProcDump", case=case, dump=dump, plugin="windows.pslist.PsList")
    Finding.objects.create(
        case=case,
        evidence=evidence,
        mitre_attack_technique="T1055",
        severity="High",
        note="Injected thread",
    )

    client.force_login(admin)
    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"

    create_html = client.get(reverse("website:case_create"), HTTP_HX_REQUEST="true").content.decode()
    assert "Crea Nuovo Caso" in create_html
    assert "Collaboratori" in create_html

    import_html = client.get(reverse("website:case_import"), HTTP_HX_REQUEST="true").content.decode()
    assert "Importa Pacchetto Caso" in import_html
    assert "Verifica e importa" in import_html

    ev_html = client.get(reverse("website:evidence_create"), HTTP_HX_REQUEST="true").content.decode()
    assert "Aggiungi al caso" in ev_html
    assert "Aggiungi Evidenza" in ev_html

    find_html = client.get(
        reverse("website:finding_create", kwargs={"evidence_pk": evidence.pk}),
        HTTP_HX_REQUEST="true",
    ).content.decode()
    assert "Promuovi a Finding" in find_html
    assert "Tecnica/e MITRE ATT&amp;CK" in find_html

    detail_html = client.get(
        reverse("website:case_detail", kwargs={"pk": case.pk}),
        HTTP_HX_REQUEST="true",
    ).content.decode()
    assert "Evidenze" in detail_html
    assert "Finding" in detail_html
    assert "Matrice di Copertura MITRE ATT&CK" in detail_html
    assert "Timeline Investigativa" in detail_html
    assert "Genera Report" in detail_html

    status_resp = client.post(
        reverse("website:case_change_status", kwargs={"pk": case.pk}),
        {"status": "Closed"},
    )
    assert status_resp.status_code == 200
    trigger_payload = json.loads(status_resp["HX-Trigger"])
    assert trigger_payload["showMessage"]["title"] == "Operazione completata!"
    assert "Chiuso" in trigger_payload["showMessage"]["content"]


def test_dump_triage_secrets_narrative_playbooks_translated_in_italian(client, admin, dump):
    assign_perm("can_see", admin, dump)
    client.force_login(admin)
    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"

    triage_html = client.get(reverse("website:dump_triage", kwargs={"index": dump.index})).content.decode()
    assert '<html lang="it">' in triage_html
    assert "Triage Forense e Rischio Comportamentale" in triage_html
    assert "Tutte le Anomalie" in triage_html
    assert "Rischio Stimato" in triage_html
    assert "Rivaluta" in triage_html
    assert "Nessuna Anomalia Comportamentale Rilevata" in triage_html

    suppressions_html = client.get(reverse("website:triage_suppressions")).content.decode()
    assert "Regole di soppressione — Orochi" in suppressions_html
    assert "Regole di soppressione" in suppressions_html
    assert "Nessuna regola di soppressione corrispondente." in suppressions_html

    secrets_html = client.get(reverse("website:dump_secrets", kwargs={"index": dump.index})).content.decode()
    assert '<html lang="it">' in secrets_html
    assert "Hub Segreti e Credenziali" in secrets_html
    assert "Riscansiona Segreti" in secrets_html
    assert "Nessun Segreto o Credenziale Hardcoded Rilevata" in secrets_html

    narrative_html = client.get(reverse("website:dump_narrative", kwargs={"index": dump.index})).content.decode()
    assert '<html lang="it">' in narrative_html
    assert "Narrativa IA di Triage Forense" in narrative_html
    assert "Genera Narrativa IA di Triage Forense" in narrative_html
    assert "Garanzie e Controlli Forensi:" in narrative_html
    assert "Modello Ollama:" in narrative_html
    assert "Genera Narrativa di Triage" in narrative_html

    playbooks_html = client.get(reverse("website:dump_playbooks", kwargs={"index": dump.index})).content.decode()
    assert '<html lang="it">' in playbooks_html
    assert "Gestisci Playbook" in playbooks_html
    assert "Vedi Risultati Triage" in playbooks_html
    assert "Playbook" in playbooks_html


def test_dump_dossier_tree_network_iocs_and_pivot_translated_in_italian(client, admin, dump):
    assign_perm("can_see", admin, dump)
    client.force_login(admin)
    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"

    dossier_html = client.get(
        reverse("website:dump_process_dossier", kwargs={"index": dump.index, "pid": 100})
    ).content.decode()
    assert '<html lang="it">' in dossier_html
    assert "Dossier Processo 360&deg;" in dossier_html
    assert "Copertura Plugin Forensi:" in dossier_html
    assert "Riga di Comando e Contesto di Esecuzione" in dossier_html
    assert "Processi Figli (0)" in dossier_html

    tree_html = client.get(reverse("website:dump_process_tree", kwargs={"index": dump.index})).content.decode()
    assert '<html lang="it">' in tree_html
    assert "Albero di Esecuzione Processi" in tree_html
    assert "Nessuna Gerarchia Processi Disponibile" in tree_html
    assert "Solo Sospetti" in tree_html

    network_html = client.get(reverse("website:dump_network", kwargs={"index": dump.index})).content.decode()
    assert '<html lang="it">' in network_html
    assert "Grafo Connessioni di Rete e Geo-Mappa" in network_html
    assert "Nessun Socket di Rete Trovato" in network_html
    assert "Topologia" in network_html
    assert "Geo-Mappa" in network_html

    iocs_html = client.get(reverse("website:dump_iocs", kwargs={"index": dump.index})).content.decode()
    assert '<html lang="it">' in iocs_html
    assert "Hub Threat Intel e Estrazione IOC" in iocs_html
    assert "Nessun Indicatore Ancora Estratto" in iocs_html
    assert "Estrai Indicatori" in iocs_html
    assert "Solo Minacce" in iocs_html

    pivot_html = client.get(
        reverse("website:ioc_pivot", kwargs={"ioc_type": "ip"}),
        {"value": "198.51.100.1"},
    ).content.decode()
    assert '<html lang="it">' in pivot_html
    assert "Pivot IOC: 198.51.100.1 — Orochi" in pivot_html
    assert "Salva come watchlist" in pivot_html
    assert "Questo IOC non compare in alcun dump visibile." in pivot_html


def test_search_hunt_watchlists_rules_playbooks_workflows_translated_in_italian(client, admin):
    client.force_login(admin)
    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"

    search_html = client.get(reverse("website:global_search")).content.decode()
    assert '<html lang="it">' in search_html
    assert "Ricerca Globale Vettoriale - Orochi" in search_html
    assert "Cerca ovunque" in search_html
    assert "Cerca per titolo del caso, stato, descrizione, finding e note dei collaboratori." in search_html

    hunt_html = client.get(reverse("website:hunt")).content.decode()
    assert '<html lang="it">' in hunt_html
    assert "Retro-Hunt — Orochi" in hunt_html
    assert "Avvia hunt" in hunt_html
    assert "Pianificazione" in hunt_html
    assert "Nessuna hunt ancora eseguita." in hunt_html

    watchlists_html = client.get(reverse("website:watchlists")).content.decode()
    assert '<html lang="it">' in watchlists_html
    assert "Watchlist — Orochi" in watchlists_html
    assert "Console Retro-Hunt" in watchlists_html
    assert "Nuova watchlist" in watchlists_html

    rules_html = client.get(reverse("website:rules_hub")).content.decode()
    assert '<html lang="it">' in rules_html
    assert "Hub Regole di Rilevamento — Orochi" in rules_html
    assert "Nuova Regola" in rules_html
    assert "Salva Regola" in rules_html

    playbooks_html = client.get(reverse("website:list_playbooks")).content.decode()
    assert '<html lang="it">' in playbooks_html
    assert "Playbook di Incident Response" in playbooks_html
    assert "Nuovo Playbook Personalizzato" in playbooks_html
    assert "Nuovo Workflow" in playbooks_html

    workflow_html = client.get(reverse("website:workflow_editor_new")).content.decode()
    assert '<html lang="it">' in workflow_html
    assert "Nuovo workflow" in workflow_html
    assert "Editor workflow" in workflow_html
    assert "Torna ai playbook" in workflow_html
    assert "Adatta allo schermo" in workflow_html


def test_area4b_temporal_diff_and_js_catalog_translated_in_italian(client, admin):
    host = Host.objects.create(name=f"diff-host-{uuid4().hex[:4]}")
    d1 = _dump(host, admin, "diff_t1")
    d2 = _dump(host, admin, "diff_t2")

    client.force_login(admin)
    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"

    js_body = client.get(reverse("javascript-catalog")).content.decode()
    assert "Crea nuovo playbook personalizzato" in js_body
    assert "Rivaluta triage e punteggio di rischio" in js_body
    assert "in esecuzione" in js_body
    assert "Simboli aggiunti!" in js_body
    assert "Scansione YARA" in js_body

    diff_html = client.get(reverse("website:temporal_diff", args=[d1.index, d2.index])).content.decode()
    assert '<html lang="it">' in diff_html
    assert "Diff temporale:" in diff_html
    assert "Scambia T1 / T2" in diff_html
    assert "Delta processi" in diff_html
    assert "Confronta risultati plugin (Compare-2-Results)" in diff_html


def test_area5_operations_audit_symbols_and_users_translated_in_italian(client, admin):
    client.force_login(admin)
    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"

    ops_html = client.get(reverse("website:operations")).content.decode()
    assert '<html lang="it">' in ops_html
    assert "Operazioni e manutenzione periodica" in ops_html
    assert "Job di manutenzione periodica" in ops_html

    audit_html = client.get(reverse("website:audit_log")).content.decode()
    assert '<html lang="it">' in audit_html
    assert "Esplora registro di audit" in audit_html
    assert "Esporta CSV" in audit_html

    symbols_html = client.get(reverse("website:list_symbols")).content.decode()
    assert '<html lang="it">' in symbols_html
    assert "Gestisci simboli" in symbols_html
    assert "Carica simboli" in symbols_html

    plugins_html = client.get(reverse("users:plugins", args=[admin.username])).content.decode()
    assert '<html lang="it">' in plugins_html
    assert "Gestisci plugin" in plugins_html
    assert "Catalogo plugin della community" in plugins_html

    bookmarks_html = client.get(reverse("users:bookmarks", args=[admin.username])).content.decode()
    assert '<html lang="it">' in bookmarks_html
    assert "Segnalibro aggiornato." in bookmarks_html

    rules_html = client.get(reverse("users:rules", args=[admin.username])).content.decode()
    assert '<html lang="it">' in rules_html
    assert "Gestisci regole" in rules_html
    assert "Tester live YARA e Sandbox Retro-Hunt" in rules_html

    tokens_html = client.get(reverse("users:tokens")).content.decode()
    assert '<html lang="it">' in tokens_html
    assert "Genera nuovo token API" in tokens_html
    assert "Scadenza" in tokens_html

    notif_html = client.get(reverse("users:notifications")).content.decode()
    assert '<html lang="it">' in notif_html
    assert "Impostazioni notifiche" in notif_html
    assert "Salva preferenze" in notif_html


def test_area6_ctf_report_errors_and_manage_translated_in_italian(client, admin, rf):
    case = Case.objects.create(name="CTF Localization Case", user=admin, ctf_mode="practice", ctf_published=True)

    client.force_login(admin)
    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"

    challenges_html = client.get(reverse("ctf:ctf_challenges")).content.decode()
    assert '<html lang="it">' in challenges_html
    assert "Sfide CTF" in challenges_html
    assert "Avvia sfida" in challenges_html or "Gestisci" in challenges_html

    scoreboard_html = client.get(reverse("ctf:case_ctf_scoreboard", args=[case.pk])).content.decode()
    assert '<html lang="it">' in scoreboard_html
    assert "Classifica" in scoreboard_html
    assert "Tutte le sfide" in scoreboard_html
    assert "Nessun invio ancora effettuato." in scoreboard_html

    manage_html = client.get(reverse("account_change_password")).content.decode()
    assert '<html lang="it">' in manage_html
    assert "Cambia email" in manage_html
    assert "Cambia password" in manage_html
    assert "Autenticazione a due fattori" in manage_html
    assert "Token API" in manage_html

    req = rf.get("/")
    req.user = admin
    with translation.override("it"):
        report_html = render_to_string(
            "reports/default_report.html",
            {"case": case, "findings": [], "evidences": [], "timeline_events": []},
        )
        assert '<html lang="it">' in report_html
        assert "REPORT DI INCIDENTE OROCHI" in report_html
        assert "Stampa / Salva PDF" in report_html
        assert "Nessun finding registrato per questo caso." in report_html

        err400 = render_to_string("400.html", request=req)
        assert "Richiesta non valida" in err400
        err403 = render_to_string("403.html", request=req)
        assert "Accesso negato" in err403
        err404 = render_to_string("404.html", request=req)
        assert "Pagina non trovata" in err404
        assert "Torna alla Home" in err404
        err500 = render_to_string("500.html", request=req)
        assert "Errore interno del server" in err500


@pytest.mark.parametrize("filename", ["django.po", "djangojs.po"])
def test_italian_po_catalog_has_no_fuzzy_or_empty_translations(filename):
    entries = _parse_po_entries(LOCALE_DIR / filename)
    msgids = [e for e in entries if e["msgid"] != ""]
    assert msgids, f"{filename} has no message entries"
    fuzzy = [e["msgid"] for e in msgids if e["fuzzy"]]
    untranslated = [
        e["msgid"] for e in msgids if not e["msgstrs"] or any(not val.strip() for val in e["msgstrs"].values())
    ]
    assert not fuzzy, f"Fuzzy entries in {filename}: {fuzzy}"
    assert not untranslated, f"Untranslated entries in {filename}: {untranslated}"
