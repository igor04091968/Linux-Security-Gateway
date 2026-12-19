import init, * as bindings from "/lsg-web.js";

const wasm = await init({ module_or_path: "/lsg-web_bg.wasm" });
window.wasmBindings = bindings;
window.dispatchEvent(new CustomEvent("TrunkApplicationStarted", { detail: { wasm } }));
