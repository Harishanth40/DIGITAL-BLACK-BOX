/* ==========================================================================
   DIGITAL BLACK BOX - EVENT RELATIONSHIP MAP GRAPH VISUALIZER
   ========================================================================== */

const RelationshipMap = {
    container: null,

    init() {
        this.container = document.getElementById('event-relationship-map-svg');
    },

    escapeXml(str) {
        return String(str == null ? '' : str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    },

    computePositions(nodes) {
        if (nodes.length === 1) {
            return { [nodes[0].id]: { x: 240, y: 110 } };
        }

        // Preserve original classic layout for 5-node simulation graphs (n1..n5)
        const preset = {
            'n1': { x: 75, y: 55 },
            'n2': { x: 75, y: 165 },
            'n3': { x: 235, y: 55 },
            'n4': { x: 235, y: 165 },
            'n5': { x: 395, y: 110 }
        };
        if (nodes.every(n => preset[n.id])) {
            return preset;
        }

        // Dynamic layout for real incident graphs (signals on left/middle converging to final node)
        const positions = {};
        const endNode = nodes.find(n => n.id === 'n_end') || nodes[nodes.length - 1];
        const signalNodes = nodes.filter(n => n.id !== endNode.id);

        positions[endNode.id] = { x: 380, y: 110 };

        const count = signalNodes.length;
        if (count === 1) {
            positions[signalNodes[0].id] = { x: 130, y: 110 };
        } else if (count > 1) {
            const topPad = 38;
            const bottomPad = 182;
            const stepY = (bottomPad - topPad) / Math.max(1, count - 1);
            signalNodes.forEach((node, idx) => {
                const colX = count > 3 && idx % 2 === 1 ? 215 : 105;
                positions[node.id] = { x: colX, y: Math.round(topPad + idx * stepY) };
            });
        }
        return positions;
    },

    render(mapData) {
        if (!this.container) return;
        if (!mapData || !Array.isArray(mapData.nodes) || mapData.nodes.length === 0) {
            this.container.innerHTML = '<div class="empty-state-text">No event relationship graph available.</div>';
            return;
        }

        const nodes = mapData.nodes;
        const links = Array.isArray(mapData.links) ? mapData.links : [];
        const positions = this.computePositions(nodes);

        let svgHtml = `
            <svg width="480" height="220" viewBox="0 0 480 220" style="background:#080b0f; border:1px solid #232d3d;">
                <defs>
                    <marker id="arrow" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                        <path d="M 0 0 L 10 5 L 0 10 z" fill="#f59e0b" />
                    </marker>
                </defs>
        `;

        // Render Links
        links.forEach(link => {
            const src = positions[link.source];
            const tgt = positions[link.target];
            if (!src || !tgt) return;

            svgHtml += `
                <line x1="${src.x}" y1="${src.y}" x2="${tgt.x}" y2="${tgt.y}"
                      stroke="#f59e0b" stroke-width="1.5" stroke-dasharray="4 2" marker-end="url(#arrow)" />
            `;
        });

        // Render Nodes
        nodes.forEach(node => {
            const pos = positions[node.id] || { x: 240, y: 110 };
            const color = node.severity === 'CRITICAL'
                ? '#ef4444'
                : (node.severity === 'INFO' ? '#38bdf8' : '#f59e0b');
            const label = this.escapeXml(node.label || '');

            svgHtml += `
                <g transform="translate(${pos.x}, ${pos.y})">
                    <rect x="-64" y="-18" width="128" height="36" rx="2"
                          fill="#11161d" stroke="${color}" stroke-width="1.5" />
                    <text x="0" y="4" text-anchor="middle" fill="#e6edf3"
                          font-family="JetBrains Mono, monospace" font-size="9.5" font-weight="bold">
                        ${label}
                    </text>
                </g>
            `;
        });

        svgHtml += `</svg>`;
        this.container.innerHTML = svgHtml;
    }
};
