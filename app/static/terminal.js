// Browser terminal: xterm.js <-> WebSocket <-> gateway <-> SSH session on the device.
// Opens watch-only: the device's output streams live, keystrokes go nowhere until "Take over".
(function () {
  const host = document.getElementById("terminal");
  const statusEl = document.getElementById("term-status");
  const toggle = document.getElementById("takeover");
  const term = new Terminal({
    cursorBlink: true, scrollback: 10000, convertEol: false, disableStdin: true,
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace", fontSize: 14,
    theme: { background: "#10161d", foreground: "#d6e2ee" },
  });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(host);
  fit.fit();

  let state = "connecting";
  const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host +
                           "/admin/sessions/" + host.dataset.sid + "/ws");
  ws.binaryType = "arraybuffer";
  const send = (msg) => { if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(msg)); };
  const sendSize = () => { fit.fit(); send({ type: "resize", cols: term.cols, rows: term.rows }); };

  function setState(next, message) {
    state = next;
    statusEl.textContent = message;
    const control = state === "control";
    term.options.disableStdin = !control;
    host.classList.toggle("watching", !control);
    toggle.disabled = !(state === "watching" || control);
    toggle.textContent = control ? "Hand back" : "Take over";
    if (control) term.focus();
  }

  ws.onopen = sendSize;
  ws.onmessage = (event) => {
    if (typeof event.data === "string") {
      const msg = JSON.parse(event.data);
      if (msg.type === "status") setState(msg.state, msg.message);
    } else {
      term.write(new Uint8Array(event.data));
    }
  };
  ws.onclose = () => {
    if (state !== "closed") setState("closed", "Disconnected. Reload the page to watch again.");
    else toggle.disabled = true;
  };
  term.onData((data) => { if (state === "control") send({ type: "input", data: data }); });
  window.addEventListener("resize", sendSize);
  toggle.addEventListener("click", () => {
    toggle.disabled = true;
    send({ type: state === "control" ? "handback" : "takeover" });
  });
})();
