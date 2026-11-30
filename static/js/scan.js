// scan.js - camera scanning, image upload, and calling the Flask API

const $ = (id) => document.getElementById(id);
const video = $("video");
const canvas = document.createElement("canvas");
const ctx = canvas.getContext("2d", { willReadFrequently: true });

let stream = null;
let scanning = false;

/* ---------- Tabs ---------- */
function showTab(name) {
  ["camera", "upload", "manual"].forEach((t) => {
    $("panel-" + t).classList.toggle("hidden", t !== name);
    $("tab-" + t).classList.toggle("active", t === name);
  });
  if (name !== "camera") stopCamera();
}
["camera", "upload", "manual"].forEach((t) => {
  $("tab-" + t).addEventListener("click", () => showTab(t));
});
if (location.hash === "#upload") showTab("upload");

/* ---------- Camera ---------- */
async function startCamera() {
  hideResult();
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
    video.srcObject = stream;
    await video.play();
    scanning = true;
    $("camera-status").textContent = "Camera active. Hold a QR code in front of it...";
    requestAnimationFrame(tick);
  } catch (err) {
    $("camera-status").textContent = "Could not access the camera. Please allow camera permission, or use the Upload tab.";
  }
}

function stopCamera() {
  scanning = false;
  if (stream) {
    stream.getTracks().forEach((t) => t.stop());
    stream = null;
  }
  video.srcObject = null;
}

function tick() {
  if (!scanning) return;
  if (video.readyState === video.HAVE_ENOUGH_DATA) {
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
    const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const code = jsQR(img.data, img.width, img.height);
    if (code && code.data) {
      stopCamera();
      $("camera-status").textContent = "QR code detected!";
      analyze(code.data, "camera");
      return;
    }
  }
  requestAnimationFrame(tick);
}

$("btn-start").addEventListener("click", startCamera);
$("btn-stop").addEventListener("click", () => {
  stopCamera();
  $("camera-status").textContent = "Camera stopped.";
});

/* ---------- Image upload ---------- */
function decodeImage(file) {
  return new Promise((resolve) => {
    const img = new Image();
    img.onload = () => {
      // Try a few sizes, because some images decode better when resized
      for (const maxSide of [1200, 600, 2000]) {
        const scale = Math.min(1, maxSide / Math.max(img.width, img.height));
        canvas.width = Math.round(img.width * scale);
        canvas.height = Math.round(img.height * scale);
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        const data = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = jsQR(data.data, data.width, data.height);
        if (code && code.data) return resolve(code.data);
      }
      resolve(null);
    };
    img.onerror = () => resolve(null);
    img.src = URL.createObjectURL(file);
  });
}

async function handleFile(file) {
  hideResult();
  if (!file || !file.type.startsWith("image/")) {
    $("upload-status").textContent = "Please choose an image file (PNG, JPG, etc).";
    return;
  }
  $("upload-status").textContent = "Reading QR code...";
  const text = await decodeImage(file);
  if (!text) {
    $("upload-status").textContent = "";
    showError("No QR code could be found in this image. Try a clearer, closer image.");
    return;
  }
  $("upload-status").textContent = "QR code found!";
  analyze(text, "upload");
}

$("file-input").addEventListener("change", (e) => handleFile(e.target.files[0]));
const dz = $("dropzone");
dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("drag"); });
dz.addEventListener("dragleave", () => dz.classList.remove("drag"));
dz.addEventListener("drop", (e) => {
  e.preventDefault();
  dz.classList.remove("drag");
  handleFile(e.dataTransfer.files[0]);
});

/* ---------- Manual URL ---------- */
$("btn-manual").addEventListener("click", () => {
  const value = $("manual-input").value.trim();
  if (value) analyze(value, "manual");
});
$("manual-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") $("btn-manual").click();
});

/* ---------- Talk to Flask ---------- */
async function analyze(text, source) {
  hideResult();
  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: text, source: source }),
    });
    const data = await response.json();
    if (!response.ok) {
      showError(data.error || "Something went wrong.");
      return;
    }
    showResult(data);
  } catch (err) {
    showError("Could not reach the server. Is Flask running?");
  }
}

/* ---------- Show results ---------- */
function fillList(id, items, getClass, getText) {
  const ul = $(id);
  ul.innerHTML = "";
  items.forEach((item) => {
    const li = document.createElement("li");
    li.className = getClass(item);
    li.textContent = getText(item); // textContent is safe against XSS
    ul.appendChild(li);
  });
}

function showResult(d) {
  const box = $("result");
  box.className = "card result level-" + d.level;
  $("res-url").textContent = d.url;
  $("res-score").textContent = d.score;
  $("res-ring").style.setProperty("--p", d.score);
  $("res-status").textContent = d.status;
  $("res-note").textContent =
    d.level === "safe"
      ? "No obvious red flags found. This does not guarantee the link is safe."
      : d.level === "suspicious"
      ? "This link has warning signs. Be very careful."
      : "This link shows multiple strong signs of being malicious.";
  fillList("res-reasons", d.reasons, (r) => r.type, (r) => r.text);
  fillList("res-tips", d.recommendations, () => "", (t) => t);
  box.scrollIntoView({ behavior: "smooth", block: "start" });
}

function showError(msg) {
  $("error-box").textContent = msg;
  $("error-box").classList.remove("hidden");
}

function hideResult() {
  $("result").classList.add("hidden");
  $("error-box").classList.add("hidden");
}

$("btn-copy").addEventListener("click", () => {
  navigator.clipboard.writeText($("res-url").textContent);
  $("btn-copy").textContent = "Copied!";
  setTimeout(() => ($("btn-copy").textContent = "Copy"), 1500);
});