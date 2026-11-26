/**
 * FraudGuard - Lightweight Interactive 3D Cyber-Defense Shield (Three.js)
 * Runs ONLY on pages with #fg-hero-3d-container, respects prefers-reduced-motion,
 * pauses offscreen / when tab is hidden, and falls back silently to static image if WebGL is unavailable.
 */

(function () {
    'use strict';

    const container = document.getElementById('fg-hero-3d-container');
    if (!container) return;

    const prefersReduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReduced || typeof THREE === 'undefined') return;

    // WebGL capability check
    let renderer;
    try {
        renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true, powerPreference: 'high-performance' });
    } catch (e) {
        return; // Keep static hero image fallback
    }

    const canvas = renderer.domElement;
    canvas.className = 'fg-hero-3d-canvas';
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));

    const updateSize = () => {
        const w = container.clientWidth || 520;
        const h = container.clientHeight || 360;
        renderer.setSize(w, h, false);
        return { w, h };
    };

    const { w, h } = updateSize();
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(42, w / h, 0.1, 100);
    camera.position.set(0, 0, 5.2);

    // Lighting
    const ambient = new THREE.AmbientLight(0x94a3b8, 0.9);
    scene.add(ambient);

    const emeraldLight = new THREE.PointLight(0x10b981, 2.6, 18);
    emeraldLight.position.set(3.2, 2.4, 3.5);
    scene.add(emeraldLight);

    const cyanLight = new THREE.PointLight(0x38bdf8, 2.2, 18);
    cyanLight.position.set(-3.2, -2.0, 2.5);
    scene.add(cyanLight);

    // Master Pivot Group for mouse parallax
    const rootGroup = new THREE.Group();
    scene.add(rootGroup);

    // 1. Outer Holographic Shield Icosahedron Wireframe
    const outerGeo = new THREE.IcosahedronGeometry(1.55, 1);
    const outerWire = new THREE.WireframeGeometry(outerGeo);
    const outerMat = new THREE.LineBasicMaterial({
        color: 0x34d399,
        transparent: true,
        opacity: 0.55
    });
    const outerMesh = new THREE.LineSegments(outerWire, outerMat);
    rootGroup.add(outerMesh);

    // 2. Inner Translucent Core Octahedron
    const innerGeo = new THREE.OctahedronGeometry(0.92, 0);
    const innerMat = new THREE.MeshStandardMaterial({
        color: 0x0ea5e9,
        emissive: 0x083344,
        metalness: 0.75,
        roughness: 0.2,
        transparent: true,
        opacity: 0.85,
        flatShading: true
    });
    const innerMesh = new THREE.Mesh(innerGeo, innerMat);
    rootGroup.add(innerMesh);

    // 3. Orbiting Defense Ring
    const ringGeo = new THREE.TorusGeometry(2.05, 0.014, 12, 96);
    const ringMat = new THREE.MeshBasicMaterial({
        color: 0x38bdf8,
        transparent: true,
        opacity: 0.45
    });
    const ringMesh = new THREE.Mesh(ringGeo, ringMat);
    ringMesh.rotation.x = Math.PI / 2.6;
    ringMesh.rotation.y = 0.25;
    rootGroup.add(ringMesh);

    // 4. Atmospheric Cyber Threat Nodes (Particles)
    const particleCount = window.innerWidth < 768 ? 45 : 95;
    const positions = new Float32Array(particleCount * 3);
    for (let i = 0; i < particleCount; i++) {
        const radius = 1.9 + Math.random() * 1.6;
        const theta = Math.random() * Math.PI * 2;
        const phi = Math.acos(2 * Math.random() - 1);
        positions[i * 3]     = radius * Math.sin(phi) * Math.cos(theta);
        positions[i * 3 + 1] = radius * Math.sin(phi) * Math.sin(theta);
        positions[i * 3 + 2] = radius * Math.cos(phi);
    }
    const partGeo = new THREE.BufferGeometry();
    partGeo.setAttribute('position', new THREE.BufferAttribute(positions, 3));
    const partMat = new THREE.PointsMaterial({
        color: 0x6ee7b7,
        size: 0.045,
        transparent: true,
        opacity: 0.75
    });
    const particles = new THREE.Points(partGeo, partMat);
    rootGroup.add(particles);

    // Mount canvas cleanly inside hero visual stage
    container.appendChild(canvas);
    container.classList.add('has-3d');

    // Interactive Mouse Parallax
    let targetRx = 0;
    let targetRy = 0;
    const heroSection = container.closest('.fg-hero') || container;
    heroSection.addEventListener('mousemove', (e) => {
        const r = heroSection.getBoundingClientRect();
        const nx = (e.clientX - r.left) / Math.max(1, r.width) - 0.5;
        const ny = (e.clientY - r.top) / Math.max(1, r.height) - 0.5;
        targetRy = nx * 0.55;
        targetRx = ny * 0.35;
    }, { passive: true });

    // Resize observer
    const onResize = () => {
        const dims = updateSize();
        camera.aspect = dims.w / Math.max(1, dims.h);
        camera.updateProjectionMatrix();
    };
    window.addEventListener('resize', onResize, { passive: true });

    // Visibility & offscreen pausing for 60fps efficiency
    let isVisible = true;
    if ('IntersectionObserver' in window) {
        const io = new IntersectionObserver((entries) => {
            isVisible = entries[0] ? entries[0].isIntersecting : true;
        }, { threshold: 0.05 });
        io.observe(container);
    }

    const clock = new THREE.Clock();
    function animate() {
        requestAnimationFrame(animate);
        if (!isVisible || document.hidden) return;

        const t = clock.getElapsedTime();
        outerMesh.rotation.y = t * 0.24;
        outerMesh.rotation.x = Math.sin(t * 0.4) * 0.14;

        innerMesh.rotation.y = -t * 0.42;
        innerMesh.rotation.z = t * 0.18;

        ringMesh.rotation.z = t * 0.28;
        particles.rotation.y = t * 0.07;

        rootGroup.rotation.y += (targetRy - rootGroup.rotation.y) * 0.06;
        rootGroup.rotation.x += (targetRx - rootGroup.rotation.x) * 0.06;

        renderer.render(scene, camera);
    }
    animate();
})();
