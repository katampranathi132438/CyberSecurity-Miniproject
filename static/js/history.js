// history.js - loads and clears scan history

const body = document.getElementById("history-body");
const count = document.getElementById("count");

async function loadHistory() {
  const res = await fetch("/api/history");
  const rows = await res.json();
  body.innerHTML = "";
  count.textContent = rows.length + " scan(s) stored";

  if (rows.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.textContent = "No scans yet. Go to the Scanner page and scan a QR code.";
    td.style.textAlign = "center";
    tr.appendChild(td);
    body.appendChild(tr);
    return;
  }

  rows.forEach((r) => {
    const tr = document.createElement("tr");

    const time = document.createElement("td");
    time.textContent = r.scanned_at;

    const url = document.createElement("td");
    url.className = "url";
    url.textContent = r.url;

    const status = document.createElement("td");
    const pill = document.createElement("span");
    pill.className = "pill " + r.level;
    pill.textContent = r.status;
    status.appendChild(pill);

    const score = document.createElement("td");
    score.textContent = r.score + "/100";

    const source = document.createElement("td");
    source.textContent = r.source;

    tr.append(time, url, status, score, source);
    body.appendChild(tr);
  });
}

document.getElementById("btn-clear").addEventListener("click", async () => {
  if (!confirm("Delete all scan history?")) return;
  await fetch("/api/history/clear", { method: "POST" });
  loadHistory();
});

loadHistory();