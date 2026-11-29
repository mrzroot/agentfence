// Hero motion for agentfence: agent tool requests flying at a capability fence; only those inside the allowed gap reach the tools, the rest bounce off. Pointer moves the allowed scope, a click fires a blast-radius burst.
(() => {
  const hero = document.querySelector('.hero');
  if (!hero) return;
  const canvas = document.createElement('canvas');
  canvas.className = 'site-motion';
  canvas.setAttribute('aria-hidden', 'true');
  canvas.style.cssText = 'position:absolute;inset:0;width:100%;height:100%;z-index:-1;pointer-events:none;border-radius:inherit';
  hero.style.position = 'relative';
  hero.style.isolation = 'isolate';
  hero.prepend(canvas);
  const ctx = canvas.getContext('2d');
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  const pointer = { x: 0.5, y: 0.5, inside: false };
  let w = 0, h = 0, raf = 0, visible = true, t = 0;
  const color = (name, fb) => getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fb;

  function resize() {
    const dpr = Math.min(devicePixelRatio || 1, 2);
    w = hero.clientWidth; h = hero.clientHeight;
    canvas.width = w * dpr; canvas.height = h * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    draw();
  }

  // --- subject-specific state and drawing ---
  let reqs = [], hits = [], gy = 0.5;
  const spawn = (y, vx, vy) => reqs.push({ x: w * 0.56, y, vx, vy, out: '' });

  function draw() {
    const accent = color('--accent', '#f2b84b'), ok = color('--ok', '#5fd6a0'), bad = color('--bad', '#ff7a70'), muted = color('--muted', '#c9b99f');
    ctx.clearRect(0, 0, w, h);
    const fx = w * 0.8, top = h * 0.1, bot = h * 0.9, gh = h * 0.22;
    gy += ((pointer.inside ? pointer.y : 0.5 + Math.sin(t / 90) * 0.25) - gy) * 0.06;
    const gc = Math.max(top + gh / 2, Math.min(bot - gh / 2, gy * h));
    if (t % 26 === 0) spawn(h * (0.2 + Math.random() * 0.6), 1.3 + Math.random() * 0.7, (Math.random() - 0.5) * 0.5);
    ctx.lineWidth = 2; ctx.strokeStyle = muted; ctx.globalAlpha = 0.24; // the fence, with an open gap = granted capability
    ctx.beginPath();
    for (let y = top; y < bot; y += 12) if (Math.abs(y + 3.5 - gc) > gh / 2) { ctx.moveTo(fx, y); ctx.lineTo(fx, y + 7); }
    ctx.stroke();
    ctx.strokeStyle = ok; ctx.globalAlpha = 0.3;
    ctx.beginPath(); ctx.moveTo(fx - 5, gc - gh / 2); ctx.lineTo(fx + 5, gc - gh / 2); ctx.moveTo(fx - 5, gc + gh / 2); ctx.lineTo(fx + 5, gc + gh / 2); ctx.stroke();
    ctx.fillStyle = ok; ctx.globalAlpha = 0.2; // the tool the agent may touch, behind the fence
    ctx.fillRect(w * 0.9 - 6, gc - 6, 12, 12);
    for (const r of reqs) {
      r.x += r.vx; r.y += r.vy;
      if (!r.out && r.vx > 0 && r.x >= fx) {
        if (Math.abs(r.y - gc) < gh / 2) { r.out = 'pass'; r.vy = (gc - r.y) * 0.03; }
        else { r.out = 'deny'; r.x = fx; r.vx *= -0.6; r.vy = (Math.random() - 0.5) * 1.6; hits.push({ y: r.y, life: 30 }); }
      }
      ctx.fillStyle = r.out === 'deny' ? bad : r.out === 'pass' ? ok : accent;
      ctx.globalAlpha = r.out ? 0.45 : 0.3;
      ctx.beginPath(); ctx.arc(r.x, r.y, 3, 0, Math.PI * 2); ctx.fill();
    }
    reqs = reqs.filter(r => r.x > w * 0.45 && r.x < w * 0.9 && r.y > 0 && r.y < h);
    ctx.lineWidth = 1.5; ctx.strokeStyle = bad;
    for (const k of hits) { // impact ripple where a denied request hit the fence
      k.life--; ctx.globalAlpha = (k.life / 30) * 0.4;
      ctx.beginPath(); ctx.arc(fx, k.y, 4 + (30 - k.life) * 0.5, 0, Math.PI * 2); ctx.stroke();
    }
    hits = hits.filter(k => k.life > 0);
    ctx.globalAlpha = 1;
  }

  function loop() {
    raf = 0;
    if (!visible || document.hidden || reduced.matches) return;
    t++; draw();
    raf = requestAnimationFrame(loop);
  }
  const start = () => { if (!raf) raf = requestAnimationFrame(loop); };

  hero.addEventListener('pointermove', e => {
    const b = hero.getBoundingClientRect();
    pointer.x = (e.clientX - b.left) / b.width; pointer.y = (e.clientY - b.top) / b.height; pointer.inside = true;
  });
  hero.addEventListener('pointerleave', () => { pointer.inside = false; });
  hero.addEventListener('pointerdown', () => { // a runaway agent sprays commands in every direction; the fence contains the blast radius
    for (let i = 0; i < 14; i++) spawn(h * 0.5, 2, (i / 13 - 0.5) * 2.4);
    if (reduced.matches) draw();
  });
  new ResizeObserver(resize).observe(hero);
  new IntersectionObserver(([e]) => { visible = e.isIntersecting; start(); }).observe(hero);
  document.addEventListener('visibilitychange', start);
  reduced.addEventListener('change', () => { draw(); start(); });
  resize(); start();
})();
