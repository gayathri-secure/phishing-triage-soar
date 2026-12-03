const SHEET_ID      = 'PASTE_SPREADSHEET_ID_HERE';
const SHARED_SECRET = 'PASTE_YOUR_64_CHAR_SECRET';

/**
 * Phishing Triage - ticket store endpoint.
 * Deploy: Deploy > New deployment > Web app
 *         Execute as: Me
 *         Who has access: Anyone
 *
 * Accepts POST:
 *   {"token":"<shared secret>", "sheet":"Tickets|Decisions", "row":[ ...columns... ]}
 */

const SHEET_ID      = 'PASTE_SPREADSHEET_ID_HERE';
const SHARED_SECRET = 'PASTE_YOUR_64_CHAR_SECRET';

// column counts, so a malformed row is rejected instead of corrupting the sheet
const WIDTH = { Tickets: 15, Decisions: 6 };

function doPost(e) {
  try {
    if (!e || !e.postData || !e.postData.contents) {
      return json({ ok: false, error: 'empty body' });
    }
    const body = JSON.parse(e.postData.contents);

    if (String(body.token || '') !== SHARED_SECRET) {
      return json({ ok: false, error: 'unauthorized' });
    }

    const name = String(body.sheet || 'Tickets');
    if (!WIDTH.hasOwnProperty(name)) {
      return json({ ok: false, error: 'unknown sheet: ' + name });
    }

    const row = body.row || [];
    if (row.length !== WIDTH[name]) {
      return json({ ok: false, error: 'expected ' + WIDTH[name] + ' columns, got ' + row.length });
    }

    const sh = SpreadsheetApp.openById(SHEET_ID).getSheetByName(name);
    if (!sh) return json({ ok: false, error: 'tab not found: ' + name });

    sh.appendRow(row.map(safe));
    return json({ ok: true, sheet: name, row: sh.getLastRow() });

  } catch (err) {
    return json({ ok: false, error: String(err) });
  }
}

// lets you verify the deployment from a browser without posting anything
function doGet() {
  return json({ ok: true, service: 'phishing-ticket-store', method: 'POST only' });
}

// Formula-injection guard (OWASP CSV injection).
// Sheets parses a cell as a formula when it starts with = + - @ or a tab.
// Filenames, subjects and URLs are attacker-controlled, so every value is
// neutralised at the boundary instead of being trusted downstream.
function safe(v) {
  var s = (v === null || v === undefined) ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) {
    return "'" + s;   // leading apostrophe = "store as text" in Sheets
  }
  return s;
}

function json(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}
