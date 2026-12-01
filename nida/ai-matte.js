// AI kuondoa background (U²-Net-P, ~4.5MB, ONNX) kupitia onnxruntime-web. Inapakiwa tu mtumiaji anapochagua picha.
// Ikishindwa (hakuna mtandao/model), studio inarudi kwenye njia rahisi ya rangi bila kosa.
// Kupata ubora wa juu zaidi: weka silueta.onnx (~44MB) kwenye nida/models/ kisha badilisha MODEL_URL hapa chini.
const ORT_VER = '1.17.3';
const ORT_BASE = 'https://cdn.jsdelivr.net/npm/onnxruntime-web@' + ORT_VER + '/dist/';
const MODEL_URL = '/nida/models/u2netp.onnx';
const SIZE = 320; // U²-Net input size
const MEAN = [0.485, 0.456, 0.406], STD = [0.229, 0.224, 0.225];

let sessionP = null;
let failed = false;

function loadScript(src) {
  return new Promise((resolve, reject) => {
    if (window.ort) return resolve();
    const s = document.createElement('script');
    s.src = src; s.async = true; s.crossOrigin = 'anonymous';
    s.onload = () => resolve();
    s.onerror = () => reject(new Error('ORT load failed'));
    document.head.appendChild(s);
  });
}

function getSession() {
  if (failed) return Promise.reject(new Error('AI matte unavailable'));
  if (!sessionP) {
    sessionP = (async () => {
      const head = await fetch(MODEL_URL, { method: 'HEAD' });
      if (!head.ok) throw new Error('model missing');
      await loadScript(ORT_BASE + 'ort.min.js');
      const ort = window.ort;
      ort.env.wasm.wasmPaths = ORT_BASE;
      ort.env.wasm.numThreads = 1; // hakuna haja ya COOP/COEP headers
      const sess = await ort.InferenceSession.create(MODEL_URL, { executionProviders: ['wasm'], graphOptimizationLevel: 'all' });
      return { ort, sess };
    })().catch((e) => { failed = true; sessionP = null; throw e; });
  }
  return sessionP;
}

// Anza kupakua model mapema (mtumiaji anapobonyeza "Pakia picha")
export function warm() { getSession().catch(() => {}); }

// cv: canvas yenye picha (w×h). Inarudisha Float32Array(w*h) ya alpha 0..1, au inatupa kosa.
export async function matte(cv) {
  const { ort, sess } = await getSession();
  const W = cv.width, H = cv.height;
  const c = document.createElement('canvas'); c.width = SIZE; c.height = SIZE;
  const cx = c.getContext('2d', { willReadFrequently: true });
  cx.imageSmoothingQuality = 'high';
  cx.drawImage(cv, 0, 0, SIZE, SIZE);
  const d = cx.getImageData(0, 0, SIZE, SIZE).data;
  const n = SIZE * SIZE, f = new Float32Array(3 * n);
  let mx = 1; for (let i = 0; i < n; i++) mx = Math.max(mx, d[i * 4], d[i * 4 + 1], d[i * 4 + 2]);
  for (let i = 0; i < n; i++) {
    f[i] = (d[i * 4] / mx - MEAN[0]) / STD[0];
    f[n + i] = (d[i * 4 + 1] / mx - MEAN[1]) / STD[1];
    f[2 * n + i] = (d[i * 4 + 2] / mx - MEAN[2]) / STD[2];
  }
  const out = await sess.run({ [sess.inputNames[0]]: new ort.Tensor('float32', f, [1, 3, SIZE, SIZE]) });
  const m = out[sess.outputNames[0]].data;
  let lo = Infinity, hi = -Infinity;
  for (let i = 0; i < n; i++) { if (m[i] < lo) lo = m[i]; if (m[i] > hi) hi = m[i]; }
  const rng = Math.max(1e-6, hi - lo);

  const mc = document.createElement('canvas'); mc.width = SIZE; mc.height = SIZE;
  const mxc = mc.getContext('2d');
  const img = mxc.createImageData(SIZE, SIZE);
  for (let i = 0; i < n; i++) {
    const v = Math.round(((m[i] - lo) / rng) * 255);
    img.data[i * 4] = img.data[i * 4 + 1] = img.data[i * 4 + 2] = v; img.data[i * 4 + 3] = 255;
  }
  mxc.putImageData(img, 0, 0);
  const oc = document.createElement('canvas'); oc.width = W; oc.height = H;
  const ox = oc.getContext('2d', { willReadFrequently: true });
  ox.imageSmoothingEnabled = true; ox.imageSmoothingQuality = 'high';
  ox.drawImage(mc, 0, 0, W, H);
  const od = ox.getImageData(0, 0, W, H).data;
  const res = new Float32Array(W * H);
  for (let i = 0; i < W * H; i++) {
    let v = od[i * 4] / 255;
    v = v < 0.08 ? 0 : v > 0.92 ? 1 : (v - 0.08) / 0.84; // kunoa kingo kidogo
    res[i] = v;
  }
  return res;
}
