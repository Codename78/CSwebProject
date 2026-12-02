// FindMe 물체 인식 어댑터
// - /models/config.json 이 있으면 내가 만든 YOLO(ONNX) 모델을 브라우저에서 실행한다.
// - 설정 파일이 없거나 "enabled": false 이면 기본 모델(COCO-SSD)로 동작한다.
// 사용:  await FindMeDetector.load();  const preds = await FindMeDetector.detect(canvas);
// preds: [{ class, score, bbox: [x, y, width, height] }]  (canvas 픽셀 기준, COCO-SSD 와 같은 형태)
(function () {
    'use strict';

    const CONFIG_URL = '/models/config.json';
    const ORT_BASE = 'https://cdn.jsdelivr.net/npm/onnxruntime-web@1.20.1/dist/';
    const TFJS_URL = 'https://cdn.jsdelivr.net/npm/@tensorflow/tfjs@4.22.0/dist/tf.min.js';
    const COCO_URL = 'https://cdn.jsdelivr.net/npm/@tensorflow-models/coco-ssd@2.2.3/dist/coco-ssd.min.js';

    const SITE_CATEGORIES = ['electronics', 'wallet', 'card', 'bag', 'clothes', 'etc'];

    // 기본 모델(COCO-SSD) 용 표시 이름과 카테고리 연결
    const COCO_KO = {
        person: '사람', backpack: '백팩', umbrella: '우산', handbag: '핸드백', tie: '넥타이',
        suitcase: '캐리어', bottle: '병', cup: '컵', 'cell phone': '휴대폰', laptop: '노트북',
        mouse: '마우스', remote: '리모컨', keyboard: '키보드', book: '책', clock: '시계',
        scissors: '가위', 'teddy bear': '곰인형', tv: 'TV', 'sports ball': '공'
    };
    const COCO_CATEGORY = {
        'cell phone': 'electronics', laptop: 'electronics', mouse: 'electronics', remote: 'electronics',
        keyboard: 'electronics', tv: 'electronics', clock: 'electronics',
        backpack: 'bag', handbag: 'bag', suitcase: 'bag',
        tie: 'clothes',
        umbrella: 'etc', bottle: 'etc', cup: 'etc', book: 'etc', scissors: 'etc', 'teddy bear': 'etc', 'sports ball': 'etc'
    };

    let loadPromise = null;
    let impl = null;                 // { detect(canvas) }
    let names = {};                  // 클래스 이름 → 한글 이름
    let categories = {};             // 클래스 이름 → 사이트 카테고리
    let source = null;               // 'custom' | 'coco'
    let queue = Promise.resolve();   // 인식 요청을 한 번에 하나씩 실행

    const scripts = {};
    function loadScript(src) {
        if (!scripts[src]) {
            scripts[src] = new Promise((resolve, reject) => {
                const s = document.createElement('script');
                s.src = src;
                s.onload = resolve;
                s.onerror = () => { delete scripts[src]; reject(new Error('스크립트를 불러오지 못했습니다: ' + src)); };
                document.head.appendChild(s);
            });
        }
        return scripts[src];
    }

    const num = (v, d) => (Number.isFinite(Number(v)) && v !== null && v !== '' ? Number(v) : d);

    // ===== 설정 파일 =====
    async function readConfig() {
        let res;
        try {
            res = await fetch(CONFIG_URL, { cache: 'no-cache' });
        } catch (e) {
            return null;                              // 서버 없음 → 기본 모델
        }
        if (!res.ok) return null;                     // 파일 없음 → 기본 모델
        let cfg;
        try {
            cfg = await res.json();
        } catch (e) {
            throw new Error('models/config.json 이 올바른 JSON 형식이 아닙니다.');
        }
        return cfg && cfg.enabled !== false ? cfg : null;
    }

    // ===== 내가 만든 YOLO (ONNX) =====
    async function loadCustom(cfg) {
        const format = cfg.format || 'yolov8';
        if (!['yolov8', 'yolov5', 'end2end'].includes(format)) {
            throw new Error('config.json 의 format 은 yolov8, yolov5, end2end 중 하나여야 합니다.');
        }
        if (!cfg.model) throw new Error('config.json 에 model 경로가 없습니다.');

        const size = Math.round(num(cfg.inputSize, 640));
        const scoreTh = num(cfg.scoreThreshold, 0.4);
        const iouTh = num(cfg.iouThreshold, 0.5);
        const labels = Array.isArray(cfg.labels) ? cfg.labels.map(String) : [];

        await loadScript(ORT_BASE + 'ort.min.js');
        const ort = window.ort;
        ort.env.wasm.wasmPaths = ORT_BASE;
        ort.env.wasm.numThreads = 1;                  // 특별한 서버 설정 없이 동작하게 함

        const session = await ort.InferenceSession.create(cfg.model, { executionProviders: ['wasm'] });
        const inputName = session.inputNames[0];
        const outputName = session.outputNames[0];

        const buf = document.createElement('canvas');
        buf.width = buf.height = size;
        const bctx = buf.getContext('2d', { willReadFrequently: true });

        names = (cfg.labelsKo && typeof cfg.labelsKo === 'object') ? cfg.labelsKo : {};
        categories = {};
        Object.entries(cfg.categories || {}).forEach(([cls, cat]) => {
            if (SITE_CATEGORIES.includes(cat)) categories[cls] = cat;
            else console.warn('[FindMeDetector] 알 수 없는 카테고리 무시:', cls, '→', cat);
        });

        let warned = false;

        return {
            async detect(canvas) {
                const w = canvas.width, h = canvas.height;

                // 비율을 유지한 채 정사각형에 맞추고 남는 곳은 회색으로 채움 (letterbox)
                const r = Math.min(size / w, size / h);
                const nw = Math.round(w * r), nh = Math.round(h * r);
                const padX = (size - nw) / 2, padY = (size - nh) / 2;
                bctx.fillStyle = 'rgb(114,114,114)';
                bctx.fillRect(0, 0, size, size);
                bctx.drawImage(canvas, 0, 0, w, h, padX, padY, nw, nh);

                // RGB, 0~1, NCHW
                const px = bctx.getImageData(0, 0, size, size).data;
                const area = size * size;
                const input = new Float32Array(3 * area);
                for (let i = 0; i < area; i++) {
                    input[i] = px[i * 4] / 255;
                    input[area + i] = px[i * 4 + 1] / 255;
                    input[2 * area + i] = px[i * 4 + 2] / 255;
                }

                const out = await session.run({ [inputName]: new ort.Tensor('float32', input, [1, 3, size, size]) });
                const t = out[outputName];

                let decoded;
                if (format === 'yolov8') decoded = decodeV8(t.data, t.dims, scoreTh);
                else if (format === 'yolov5') decoded = decodeV5(t.data, t.dims, scoreTh);
                else decoded = decodeEnd2End(t.data, t.dims, scoreTh);

                if (!warned && labels.length && decoded.nc && decoded.nc !== labels.length) {
                    warned = true;
                    console.warn('[FindMeDetector] 모델의 클래스 수(' + decoded.nc + ')와 labels 개수(' + labels.length + ')가 다릅니다. config.json 을 확인하세요.');
                }

                const kept = format === 'end2end' ? decoded.list : nms(decoded.list, iouTh);

                return kept.map((c) => {
                    const x1 = clamp((c.x1 - padX) / r, 0, w);
                    const y1 = clamp((c.y1 - padY) / r, 0, h);
                    const x2 = clamp((c.x2 - padX) / r, 0, w);
                    const y2 = clamp((c.y2 - padY) / r, 0, h);
                    return {
                        class: labels[c.cls] !== undefined ? labels[c.cls] : 'class_' + c.cls,
                        score: c.score,
                        bbox: [x1, y1, x2 - x1, y2 - y1]
                    };
                }).filter((p) => p.bbox[2] > 1 && p.bbox[3] > 1);
            }
        };
    }

    const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));

    // YOLOv8 / YOLO11: 출력 [1, 4+클래스수, 후보수]  (박스 cx,cy,w,h + 클래스별 점수)
    function decodeV8(data, dims, scoreTh) {
        if (dims.length !== 3) throw new Error('예상하지 못한 출력 모양입니다: [' + dims.join(', ') + ']. config.json 의 format 을 확인하세요.');
        const channelFirst = dims[1] < dims[2];
        const feat = channelFirst ? dims[1] : dims[2];
        const n = channelFirst ? dims[2] : dims[1];
        const nc = feat - 4;
        if (nc < 1) throw new Error('출력에서 클래스를 찾지 못했습니다: [' + dims.join(', ') + ']. config.json 의 format 을 확인하세요.');
        const step = channelFirst ? n : 1;
        const list = [];
        for (let i = 0; i < n; i++) {
            const base = channelFirst ? i : i * feat;
            let best = 0, bestScore = 0;
            for (let c = 0; c < nc; c++) {
                const s = data[base + (4 + c) * step];
                if (s > bestScore) { bestScore = s; best = c; }
            }
            if (bestScore < scoreTh) continue;
            const cx = data[base], cy = data[base + step], bw = data[base + 2 * step], bh = data[base + 3 * step];
            list.push({ cls: best, score: bestScore, x1: cx - bw / 2, y1: cy - bh / 2, x2: cx + bw / 2, y2: cy + bh / 2 });
        }
        return { list, nc };
    }

    // YOLOv5: 출력 [1, 후보수, 5+클래스수]  (cx,cy,w,h, 물체 점수, 클래스별 점수)
    function decodeV5(data, dims, scoreTh) {
        if (dims.length !== 3) throw new Error('예상하지 못한 출력 모양입니다: [' + dims.join(', ') + ']. config.json 의 format 을 확인하세요.');
        const n = dims[1], feat = dims[2];
        const nc = feat - 5;
        if (nc < 1) throw new Error('출력에서 클래스를 찾지 못했습니다: [' + dims.join(', ') + ']. config.json 의 format 을 확인하세요.');
        const list = [];
        for (let i = 0; i < n; i++) {
            const base = i * feat;
            const obj = data[base + 4];
            if (obj < scoreTh) continue;
            let best = 0, bestScore = 0;
            for (let c = 0; c < nc; c++) {
                const s = data[base + 5 + c];
                if (s > bestScore) { bestScore = s; best = c; }
            }
            const score = obj * bestScore;
            if (score < scoreTh) continue;
            const cx = data[base], cy = data[base + 1], bw = data[base + 2], bh = data[base + 3];
            list.push({ cls: best, score, x1: cx - bw / 2, y1: cy - bh / 2, x2: cx + bw / 2, y2: cy + bh / 2 });
        }
        return { list, nc };
    }

    // NMS 가 모델 안에 들어 있는 경우 (YOLOv10 등): 출력 [1, 후보수, 6]  (x1,y1,x2,y2, 점수, 클래스)
    function decodeEnd2End(data, dims, scoreTh) {
        if (dims.length !== 3 || dims[2] < 6) throw new Error('예상하지 못한 출력 모양입니다: [' + dims.join(', ') + ']. config.json 의 format 을 확인하세요.');
        const n = dims[1], feat = dims[2];
        const list = [];
        for (let i = 0; i < n; i++) {
            const b = i * feat;
            const score = data[b + 4];
            if (score < scoreTh) continue;
            list.push({ cls: Math.round(data[b + 5]), score, x1: data[b], y1: data[b + 1], x2: data[b + 2], y2: data[b + 3] });
        }
        return { list, nc: 0 };
    }

    function iou(a, b) {
        const ix = Math.max(0, Math.min(a.x2, b.x2) - Math.max(a.x1, b.x1));
        const iy = Math.max(0, Math.min(a.y2, b.y2) - Math.max(a.y1, b.y1));
        const inter = ix * iy;
        const ua = (a.x2 - a.x1) * (a.y2 - a.y1) + (b.x2 - b.x1) * (b.y2 - b.y1) - inter;
        return ua > 0 ? inter / ua : 0;
    }

    // 클래스별 NMS: 같은 물체를 가리키는 겹친 박스를 하나만 남김
    function nms(list, iouTh) {
        list.sort((a, b) => b.score - a.score);
        const cand = list.slice(0, 300);
        const keep = [];
        for (const c of cand) {
            let ok = true;
            for (const k of keep) {
                if (k.cls === c.cls && iou(k, c) > iouTh) { ok = false; break; }
            }
            if (ok) keep.push(c);
            if (keep.length >= 100) break;
        }
        return keep;
    }

    // ===== 기본 모델 (COCO-SSD) =====
    async function loadCoco() {
        await loadScript(TFJS_URL);
        await loadScript(COCO_URL);
        const model = await window.cocoSsd.load({ base: 'lite_mobilenet_v2' });
        names = COCO_KO;
        categories = COCO_CATEGORY;
        return {
            async detect(canvas) {
                const preds = await model.detect(canvas, 20);
                return preds.filter((p) => p.score >= 0.5);
            }
        };
    }

    // ===== 공개 API =====
    function load() {
        if (!loadPromise) {
            loadPromise = (async () => {
                const cfg = await readConfig();
                if (cfg) {
                    impl = await loadCustom(cfg);
                    source = 'custom';
                } else {
                    impl = await loadCoco();
                    source = 'coco';
                }
                return { source };
            })();
            loadPromise.catch(() => { loadPromise = null; });   // 실패하면 다음 사진에서 다시 시도
        }
        return loadPromise;
    }

    function detect(canvas) {
        const run = async () => { await load(); return impl.detect(canvas); };
        queue = queue.catch(() => {}).then(run);
        return queue;
    }

    window.FindMeDetector = {
        load,
        detect,
        labelKo: (cls) => names[cls] || cls,
        categoryOf: (cls) => categories[cls] || null,
        get source() { return source; }
    };
})();