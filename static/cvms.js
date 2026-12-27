/* Pure vanilla JS visualizations (no third-party charting or UI libraries). */
(function (global) {
  'use strict';

  function roundTopRect(ctx, x, y, w, h, r) {
    if (h <= 0 || w <= 0) return;
    const radius = Math.min(r, w / 2, h);
    ctx.beginPath();
    ctx.moveTo(x, y + h);
    ctx.lineTo(x, y + radius);
    ctx.quadraticCurveTo(x, y, x + radius, y);
    ctx.lineTo(x + w - radius, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + radius);
    ctx.lineTo(x + w, y + h);
    ctx.closePath();
    ctx.fill();
  }

  function renderBarChart(canvasId, config) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    const labels = config.labels || [];
    const datasets = config.datasets || [];
    const stacked = Boolean(config.stacked);
    const showLegend = config.showLegend !== false && datasets.length > 1;

    function draw() {
      const parent = canvas.parentElement;
      const width = parent ? parent.clientWidth : 400;
      const height = parent ? parent.clientHeight : 220;
      if (!width || !height) return;

      const dpr = global.devicePixelRatio || 1;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = width + 'px';
      canvas.style.height = height + 'px';

      const ctx = canvas.getContext('2d');
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      const padTop = showLegend ? 28 : 12;
      const padRight = 14;
      const padBottom = 28;
      const padLeft = 32;
      const plotW = Math.max(40, width - padLeft - padRight);
      const plotH = Math.max(40, height - padTop - padBottom);

      let maxVal = 1;
      for (let i = 0; i < labels.length; i++) {
        if (stacked) {
          let sum = 0;
          for (const ds of datasets) sum += Number(ds.data[i] || 0);
          if (sum > maxVal) maxVal = sum;
        } else {
          for (const ds of datasets) {
            const v = Number(ds.data[i] || 0);
            if (v > maxVal) maxVal = v;
          }
        }
      }
      const step = Math.max(1, Math.ceil(maxVal / 4));
      const yMax = step * 4;

      ctx.font = '11px "IBM Plex Sans", -apple-system, sans-serif';
      ctx.textBaseline = 'middle';

      // Legend
      if (showLegend) {
        let lx = width - padRight;
        ctx.textAlign = 'left';
        for (let d = datasets.length - 1; d >= 0; d--) {
          const ds = datasets[d];
          const textW = ctx.measureText(ds.label || '').width;
          lx -= textW;
          ctx.fillStyle = '#85858b';
          ctx.fillText(ds.label || '', lx, 11);
          lx -= 16;
          ctx.fillStyle = ds.color || '#52525b';
          ctx.fillRect(lx, 7, 10, 8);
          lx -= 14;
        }
      }

      // Grid lines + Y ticks
      ctx.strokeStyle = 'rgba(237, 237, 237, 0.08)';
      ctx.lineWidth = 1;
      ctx.fillStyle = '#85858b';
      ctx.textAlign = 'right';
      for (let v = 0; v <= yMax; v += step) {
        const y = Math.round(padTop + plotH - (v / yMax) * plotH) + 0.5;
        ctx.beginPath();
        ctx.moveTo(padLeft, y);
        ctx.lineTo(width - padRight, y);
        ctx.stroke();
        ctx.fillText(String(v), padLeft - 8, y);
      }

      if (!labels.length) {
        ctx.fillStyle = '#85858b';
        ctx.textAlign = 'center';
        ctx.fillText('No records', padLeft + plotW / 2, padTop + plotH / 2);
        return;
      }

      // Bars + X labels
      const slotW = plotW / labels.length;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'top';

      for (let i = 0; i < labels.length; i++) {
        const cx = padLeft + slotW * (i + 0.5);
        if (stacked) {
          const barW = Math.min(44, Math.max(12, slotW * 0.48));
          let yBase = padTop + plotH;
          datasets.forEach((ds, dIdx) => {
            const val = Number(ds.data[i] || 0);
            if (val <= 0) return;
            const barH = (val / yMax) * plotH;
            const yTop = yBase - barH;
            ctx.fillStyle = ds.color || '#52525b';
            const isTop = datasets.slice(dIdx + 1).every(next => Number(next.data[i] || 0) <= 0);
            if (isTop) {
              roundTopRect(ctx, cx - barW / 2, yTop, barW, barH, 4);
            } else {
              ctx.fillRect(cx - barW / 2, yTop, barW, barH);
            }
            yBase = yTop;
          });
        } else {
          const count = Math.max(1, datasets.length);
          const groupW = Math.min(64, Math.max(16, slotW * 0.62));
          const gap = count > 1 ? 4 : 0;
          const barW = Math.max(6, (groupW - gap * (count - 1)) / count);
          const startX = cx - (barW * count + gap * (count - 1)) / 2;
          datasets.forEach((ds, dIdx) => {
            const val = Number(ds.data[i] || 0);
            if (val <= 0) return;
            const barH = (val / yMax) * plotH;
            const bx = startX + dIdx * (barW + gap);
            const by = padTop + plotH - barH;
            ctx.fillStyle = (Array.isArray(ds.colors) ? ds.colors[i] : ds.color) || '#52525b';
            roundTopRect(ctx, bx, by, barW, barH, 4);
          });
        }

        ctx.fillStyle = '#85858b';
        ctx.fillText(labels[i], cx, padTop + plotH + 8);
      }
    }

    draw();
    global.addEventListener('resize', draw);
  }

  function renderTopology(containerId, tooltipId, graphData) {
    const container = document.getElementById(containerId);
    const tooltip = document.getElementById(tooltipId);
    if (!container) return;

    const width = container.clientWidth || 760;
    const height = container.clientHeight || 340;
    const ns = 'http://www.w3.org/2000/svg';

    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('width', '100%');
    svg.setAttribute('height', '100%');
    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
    container.appendChild(svg);

    const g = document.createElementNS(ns, 'g');
    svg.appendChild(g);

    const nodes = (graphData.nodes || []).map((n, idx) => {
      const angle = (idx / Math.max(1, graphData.nodes.length)) * Math.PI * 2;
      const radius = Math.min(width, height) * 0.28;
      return {
        ...n,
        x: width / 2 + Math.cos(angle) * radius,
        y: height / 2 + Math.sin(angle) * radius,
        vx: 0,
        vy: 0,
        fx: null,
        fy: null,
      };
    });
    const byId = Object.fromEntries(nodes.map(n => [n.id, n]));
    const links = (graphData.links || [])
      .map(l => ({ ...l, sourceNode: byId[l.source], targetNode: byId[l.target] }))
      .filter(l => l.sourceNode && l.targetNode);

    if (!nodes.length) {
      const emptyText = document.createElementNS(ns, 'text');
      emptyText.setAttribute('x', String(width / 2));
      emptyText.setAttribute('y', String(height / 2));
      emptyText.setAttribute('text-anchor', 'middle');
      emptyText.setAttribute('fill', '#85858b');
      emptyText.setAttribute('font-size', '12px');
      emptyText.textContent = 'No assets, software, or findings to map yet.';
      g.appendChild(emptyText);
      return;
    }

    const sevColor = { critical: '#e5484d', high: '#e5a00d', medium: '#e5a00d', low: '#4cc38a', none: '#85858b' };
    const nodeColor = d => {
      if (d.group === 'asset') return '#2dd4bf';
      if (d.group === 'software') return '#a1a1a6';
      return sevColor[d.severity] || '#e5484d';
    };

    const linkLayer = document.createElementNS(ns, 'g');
    const nodeLayer = document.createElementNS(ns, 'g');
    g.appendChild(linkLayer);
    g.appendChild(nodeLayer);

    const linkEls = links.map(l => {
      const line = document.createElementNS(ns, 'line');
      line.setAttribute('stroke', l.kind === 'finding' ? (l.urgent ? '#e5484d' : '#e5a00d') : 'rgba(237,237,237,0.22)');
      line.setAttribute('stroke-width', l.urgent ? '2' : '1.2');
      if (l.kind === 'installed') line.setAttribute('stroke-dasharray', '3,3');
      linkLayer.appendChild(line);
      return { data: l, el: line };
    });

    let scale = 1;
    let tx = 0;
    let ty = 0;
    function applyTransform() {
      g.setAttribute('transform', `translate(${tx},${ty}) scale(${scale})`);
    }

    let draggingNode = null;
    let panning = false;
    let panStart = { x: 0, y: 0 };

    const nodeEls = nodes.map(d => {
      const group = document.createElementNS(ns, 'g');
      group.style.cursor = 'grab';

      const circle = document.createElementNS(ns, 'circle');
      circle.setAttribute('r', d.group === 'asset' ? '14' : d.group === 'vulnerability' ? '12' : '10');
      circle.setAttribute('fill', '#19191b');
      circle.setAttribute('stroke', nodeColor(d));
      circle.setAttribute('stroke-width', '1.75');

      const label = document.createElementNS(ns, 'text');
      label.textContent = d.label;
      label.setAttribute('x', '0');
      label.setAttribute('y', '24');
      label.setAttribute('text-anchor', 'middle');
      label.setAttribute('fill', '#a1a1a6');
      label.setAttribute('font-size', '11px');
      label.setAttribute('font-family', 'IBM Plex Mono, monospace');

      group.appendChild(circle);
      group.appendChild(label);
      nodeLayer.appendChild(group);

      group.addEventListener('mousedown', e => {
        e.stopPropagation();
        draggingNode = d;
        group.style.cursor = 'grabbing';
        const rect = svg.getBoundingClientRect();
        d.fx = (e.clientX - rect.left - tx) / scale;
        d.fy = (e.clientY - rect.top - ty) / scale;
        alpha = Math.max(alpha, 0.35);
      });

      group.addEventListener('mousemove', e => {
        if (!tooltip) return;
        const rect = container.getBoundingClientRect();
        tooltip.style.opacity = '1';
        tooltip.style.left = (e.clientX - rect.left + 12) + 'px';
        tooltip.style.top = (e.clientY - rect.top - 10) + 'px';
        tooltip.replaceChildren();
        const title = document.createElement('div');
        title.style.fontWeight = '500';
        title.textContent = d.label;
        const sub = document.createElement('div');
        sub.style.color = '#85858b';
        sub.style.marginTop = '2px';
        sub.textContent = `${d.group} · ${d.sub}`;
        tooltip.append(title, sub);
      });

      group.addEventListener('mouseleave', () => {
        if (tooltip) tooltip.style.opacity = '0';
      });

      return { data: d, el: group };
    });

    svg.addEventListener('mousedown', e => {
      panning = true;
      panStart = { x: e.clientX - tx, y: e.clientY - ty };
    });

    global.addEventListener('mousemove', e => {
      if (draggingNode) {
        const rect = svg.getBoundingClientRect();
        draggingNode.fx = (e.clientX - rect.left - tx) / scale;
        draggingNode.fy = (e.clientY - rect.top - ty) / scale;
        alpha = Math.max(alpha, 0.25);
      } else if (panning) {
        tx = e.clientX - panStart.x;
        ty = e.clientY - panStart.y;
        applyTransform();
      }
    });

    global.addEventListener('mouseup', () => {
      if (draggingNode) {
        draggingNode.fx = null;
        draggingNode.fy = null;
        draggingNode = null;
        nodeEls.forEach(n => { n.el.style.cursor = 'grab'; });
      }
      panning = false;
    });

    svg.addEventListener('wheel', e => {
      e.preventDefault();
      const factor = e.deltaY < 0 ? 1.1 : 0.9;
      const next = Math.min(3, Math.max(0.4, scale * factor));
      const rect = svg.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;
      tx = mx - ((mx - tx) / scale) * next;
      ty = my - ((my - ty) / scale) * next;
      scale = next;
      applyTransform();
    }, { passive: false });

    let alpha = 1.0;
    function stepPhysics() {
      if (alpha > 0.005 || draggingNode) {
        // Repulsion
        for (let i = 0; i < nodes.length; i++) {
          for (let j = i + 1; j < nodes.length; j++) {
            const a = nodes[i];
            const b = nodes[j];
            let dx = b.x - a.x;
            let dy = b.y - a.y;
            let dist2 = dx * dx + dy * dy;
            if (dist2 < 1) { dx = 1; dy = 0; dist2 = 1; }
            const dist = Math.sqrt(dist2);
            const force = (320 / dist2) * alpha;
            const fx = (dx / dist) * force;
            const fy = (dy / dist) * force;
            a.vx -= fx; a.vy -= fy;
            b.vx += fx; b.vy += fy;

            // Minimum separation
            if (dist < 62) {
              const push = ((62 - dist) * 0.15) * alpha;
              const px = (dx / dist) * push;
              const py = (dy / dist) * push;
              a.vx -= px; a.vy -= py;
              b.vx += px; b.vy += py;
            }
          }
        }

        // Link spring attraction
        for (const l of links) {
          const a = l.sourceNode;
          const b = l.targetNode;
          const dx = b.x - a.x;
          const dy = b.y - a.y;
          const dist = Math.sqrt(dx * dx + dy * dy) || 1;
          const force = (dist - 110) * 0.04 * alpha;
          const fx = (dx / dist) * force;
          const fy = (dy / dist) * force;
          a.vx += fx; a.vy += fy;
          b.vx -= fx; b.vy -= fy;
        }

        // Center gravity & velocity damping
        for (const n of nodes) {
          n.vx += (width / 2 - n.x) * 0.015 * alpha;
          n.vy += (height / 2 - n.y) * 0.015 * alpha;
          n.vx *= 0.82;
          n.vy *= 0.82;
          if (n.fx !== null && n.fy !== null) {
            n.x = n.fx;
            n.y = n.fy;
            n.vx = 0;
            n.vy = 0;
          } else {
            n.x += n.vx;
            n.y += n.vy;
          }
        }
        alpha *= 0.96;

        for (const l of linkEls) {
          l.el.setAttribute('x1', l.data.sourceNode.x.toFixed(1));
          l.el.setAttribute('y1', l.data.sourceNode.y.toFixed(1));
          l.el.setAttribute('x2', l.data.targetNode.x.toFixed(1));
          l.el.setAttribute('y2', l.data.targetNode.y.toFixed(1));
        }
        for (const n of nodeEls) {
          n.el.setAttribute('transform', `translate(${n.data.x.toFixed(1)},${n.data.y.toFixed(1)})`);
        }
      }
      global.requestAnimationFrame(stepPhysics);
    }

    global.requestAnimationFrame(stepPhysics);
  }

  global.CVMS = { renderBarChart, renderTopology };
})(window);
