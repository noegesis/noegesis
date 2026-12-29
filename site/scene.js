import * as T from "./three-r175.js";

// One full-viewport pass for the sky and a group anchored to the hero's DOM rect.
// These shapes illustrate generations. They do not encode weights or network activity.
export function start(sky, area, paused, generation) {
  const context = sky.getContext("webgl2", { alpha: false, antialias: false, powerPreference: "low-power" });
  if (!context) return;
  const renderer3 = new T.WebGLRenderer({ canvas: sky, context });
  const root = document.documentElement;
  let lost = false;
  const scene = new T.Scene(),
    camera = new T.PerspectiveCamera(37, 1, 0.1, 100);
  camera.position.z = 11;
  let seed = 1134;
  const rand = () => {
    seed = (seed * 16807) % 2147483647;
    return seed / 2147483647;
  };
  const clock = { value: 0 },
    res = { value: new T.Vector2(1, 1) },
    parallax = { value: new T.Vector2() },
    scroll = { value: 0 };
  const back = new T.Mesh(
    new T.PlaneGeometry(2, 2),
    new T.ShaderMaterial({
      uniforms: { time: clock, res, parallax, scroll },
      depthWrite: false,
      depthTest: false,
      vertexShader: `varying vec2 v;void main(){v=uv;gl_Position=vec4(position.xy,0.,1.);}`,
      fragmentShader: `
 varying vec2 v;uniform float time,scroll;uniform vec2 res,parallax;
 float hash(vec2 p){vec3 v3=fract(vec3(p.xyx)*.1031);v3+=dot(v3,v3.yzx+33.33);return fract((v3.x+v3.y)*v3.z);}
 float noise(vec2 p){vec2 a=floor(p),b=fract(p);b=b*b*(3.-2.*b);return mix(mix(hash(a),hash(a+vec2(1,0)),b.x),mix(hash(a+vec2(0,1)),hash(a+vec2(1,1)),b.x),b.y);}
 float dust(vec2 p,float m){
 vec2 i=floor(p),f=fract(p)-.5;float k=hash(i);
 f+=(vec2(hash(i+9.1),hash(i-3.7))-.5)*.8;
 float d=length(f);return (1.-smoothstep(.001,.019+.035*k*k,d))*step(.68,k)*(.5+.35*sin(k*73.+time*m))*k;}
 void main(){
 float ratio=res.x/res.y;float mobile=step(ratio,.9);
 vec2 uv=v;uv+=parallax*.008;
 vec2 p=vec2(uv.x*ratio,uv.y+scroll*.023);
 float d=distance((uv-vec2(mix(.7,.5,mobile),mix(.54,.36,mobile)))*vec2(ratio,1.),vec2(0.));
 float t=time*.055;
 float h=mix(.19,.21,mobile)+.29*(uv.x-.40)*(uv.x-.40)+.073*sin(uv.x*3.+.65+t)+scroll*.05;
 float y=uv.y-h;
 float vol=noise(p*3.+vec2(-t,.1*t))*.5+noise(p*6.+t*.48)*.25+noise(p*13.-t)*.15+noise(p*27.+t)*.07+noise(p*74.-t)*.03;
 vec3 warm=vec3(.19,.12,.55),cold=vec3(.025,.42,.60);
 vec3 col=vec3(.009,.022,.054)+vec3(.018,.04,.076)*uv.x;
 col+=mix(warm,cold,clamp(.25+uv.x*.65+.28*sin(t+uv.x*6.),0.,1.))*exp(-d*d*6.5)*(.21+.44*vol);
 float aurora=abs(y-.15*vol+.14*sin(uv.x*4.+t*.6+.15));
 float presence=mix(.22,1.,smoothstep(.05,.86,uv.x));
 col+=mix(warm,cold,uv.x)*exp(-aurora*5.)*pow(vol,3.)*1.8*presence;
 col+=vec3(.27,.29,.84)*exp(-abs(y)*13.)*vol*.45;
 float slope=smoothstep(.0,.6,uv.x)*.75+.25;
 for(int i=0;i<3;i++){
 float id=float(i);float a=uv.x*5.+id*.47;
 float w=y-.036*sin(a+.7*t)-.019*sin(a*2.-t+id)-.035*id;
 float gleam=exp(-abs(w)*60.);
 float band=.02+.025*(1.+sin(a*1.3+id-t));
 float wave=pow(.5+.5*cos((w/band)*14.+t*3.),8.);
 col+=mix(vec3(.11,.25,.86),vec3(.14,.92,.94),.5+.5*sin(a+t+id))*slope*
 (exp(-abs(w+.7*band)/band*1.8)*wave*.24+gleam*.105+exp(-abs(w)*550.)*.21);
 }
 col+=vec3(.67,.88,1.)*(dust(p*53.+vec2(t*.45,0.),1.4)*.53+dust(p*23.-vec2(t*.30,0.),.77)*.65);
 col*=1.-.42*exp(-distance(uv,vec2(.24,.54))*4.);
 col*=.54+.46*smoothstep(0.,.22,uv.y);
 col*=1.-scroll*.43;
 col+=(hash(gl_FragCoord.xy)-.5)*.016;
 gl_FragColor=vec4(col,1.);
 }`,
    })
  );
  back.frustumCulled = false;
  back.renderOrder = -100;
  scene.add(back);
  const center = new T.Group(),
    body = new T.Group();
  center.add(body);
  scene.add(center);
  const TAU = Math.PI * 2,
    { cos, sin } = Math;
  // A ring, a figure eight and a trefoil share sample indices for continuous interpolation.
  function path(a, kind) {
    if (kind === 2)
      return new T.Vector3(
        0.85 * (sin(a) + 2 * sin(2 * a)),
        0.85 * (cos(a) - 2 * cos(2 * a)) + 0.16,
        -1.12 * sin(3 * a)
      );
    if (kind === 1) return new T.Vector3(2.52 * cos(a), 1.53 * sin(2 * a), 1.22 * sin(a));
    return new T.Vector3(1.79 * cos(a), 1.79 * sin(a), 0);
  }
  const fine = matchMedia("(pointer:fine)").matches,
    nSeg = fine ? 760 : 432,
    layers = fine ? 72 : 48;
  const morph = { value: new T.Vector3(0, 0, 1) },
    px = { value: 1 },
    amp = { value: 1 },
    burst = { value: 0 };
  let origin = morph.value.clone(),
    target = origin.clone(),
    change = 10;
  const curves = [0, 1, 2].map((k) =>
    Array.from({ length: nSeg + 1 }, (_, i) => {
      const t = (i / nSeg) * TAU,
        v = path(t, k),
        e = path(t + 0.0001, k)
          .sub(path(t - 0.0001, k))
          .normalize();
      const n = e.clone().cross(new T.Vector3(0, 0, 1)).normalize();
      return { v, n, b: e.clone().cross(n).normalize() };
    })
  );
  function vertex(k, i, u, r) {
    const frame = curves[k][i],
      t = (i / nSeg) * TAU;
    const a = u + (k === 0 ? 3 : 2) * t + 0.42 * sin(3 * t);
    const radius = r * (k === 0 ? 0.79 : k === 1 ? 0.49 : 0.52);
    const x = radius * cos(a) * (1 + 0.18 * sin(3 * t + u * 2)),
      y = radius * sin(a) * (0.72 + 0.23 * sin(2 * t + u));
    const p = frame.v.clone().addScaledVector(frame.n, x).addScaledVector(frame.b, y);
    if (k === 0) p.z += 0.25 * cos(t * 3 + u);
    return p;
  }
  const common = `
uniform float time,px,amp,burst;uniform vec3 morph;attribute vec3 one;attribute vec3 two;attribute vec4 param;
varying vec3 vColor;varying float vAlpha;
void main(){
 vec3 p=position*morph.x+one*morph.y+two*morph.z;
 float along=param.x,theta=param.y;
 float wave=sin(theta*3.+along*25.-time*1.15);
 p*=1.+.013*wave+.018*cos(along*18.84+time*.71);
 p+=burst*vec3(sin(theta+along*7.),cos(theta*3.+along*12.),sin(theta+along*14.))*.27;
 vec4 mv=modelViewMatrix*vec4(p,1.);
 gl_Position=projectionMatrix*mv;
 float z=clamp((mv.z+13.)*.25,0.,1.);
 float hue=.5+.48*sin(6.283*along+theta*.33+time*.16);
 vec3 blue=vec3(.095,.29,1.0),cyan=vec3(.18,1.,.92),violet=vec3(.64,.25,1.);
 vec3 col=mix(mix(violet,blue,smoothstep(.03,.45,hue)),cyan,smoothstep(.4,.97,hue));
 float pulse=pow(.5+.5*sin(along*25.13274-time*1.65+theta*.41),11.);
 float spec=pow(.5+.5*cos(theta*5.+along*25.13274+time*.53),5.);
 col=mix(col,vec3(.86,1.,1.),pulse*.34+spec*.23);
 vColor=col;
 vAlpha=(.13+.88*z*z)*(.62+spec*.76+pulse*1.05)*param.z;
 gl_PointSize=clamp(param.w*amp*px*11./(-mv.z),1.,50.);
}`;
  const uniforms = { time: clock, px, amp, morph, burst };
  function geometry(arr) {
    let g = new T.BufferGeometry();
    for (const [i, k] of ["position", "one", "two", "param"].entries())
      g.setAttribute(k, new T.Float32BufferAttribute(arr[i], i === 3 ? 4 : 3));
    return g;
  }
  function layer(arr, type) {
    const frag =
      type === "lines"
        ? "1."
        : type === "stars"
        ? "pow(max(0.,1.-length(gl_PointCoord-.5)*2.),3.)"
        : "(1.-smoothstep(.05,.5,length(gl_PointCoord-.5)))";
    let material = new T.ShaderMaterial({
      uniforms,
      vertexShader: common,
      fragmentShader:
        `varying vec3 vColor;varying float vAlpha;void main(){gl_FragColor=vec4(vColor,vAlpha*` + frag + `);}`,
      transparent: true,
      blending: T.AdditiveBlending,
      depthWrite: false,
      depthTest: false,
    });
    const obj =
      type === "lines" ? new T.LineSegments(geometry(arr), material) : new T.Points(geometry(arr), material);
    obj.frustumCulled = false;
    body.add(obj);
  }
  const line = [[], [], [], []],
    dots = [[], [], [], []],
    haze = [[], [], [], []];
  function add(out, i, a, r, f, s) {
    for (let k = 0; k < 3; k++) {
      let p = vertex(k, i, a, r);
      out[k].push(p.x, p.y, p.z);
    }
    out[3].push(i / nSeg, a, f, s);
  }
  for (let j = 0; j < layers; j++) {
    const a = (j / layers) * TAU,
      r = 0.88 + 0.12 * cos(a * 6);
    const intense = j % 9 === 0 ? 0.89 : 0.18 + rand() * 0.23;
    for (let i = 0; i <= nSeg; i++) {
      if (i % 2 === 0 || j % 9 === 0) {
        const f = i === 0 || i === nSeg ? 1 : 2;
        for (let x = 0; x < f; x++) add(line, i, a, r, intense, 1);
      }
      add(
        dots,
        i,
        a + (rand() - 0.5) * 0.12,
        r + 0.19 * (rand() - 0.5),
        0.22 + rand() * 0.85,
        1 + rand() * 1.55
      );
      if (rand() < 0.12) add(haze, i, a, r, 0.088, 17 + rand() * 21);
    }
  }
  for (let j = 0; j < (fine ? 13000 : 6100); j++) {
    const i = Math.floor(rand() * nSeg),
      a = rand() * TAU,
      r = 0.2 + rand() ** 2 * 1.85;
    add(dots, i, a, r, rand() * 0.75, rand() * 1.95 + 1);
    if (j % 43 === 0) {
      add(haze, i, a, r, 0.62, 12);
      add(dots, i, a, r, 1, 3.1);
    }
  }
  layer(line, "lines");
  layer(dots, "points");
  layer(haze, "stars");
  let down = null,
    yaw = 0,
    tilt = 0,
    yawNow = 0,
    tiltNow = 0,
    mouseX = 0,
    mouseY = 0,
    frame = 0,
    last = 0,
    nextFrame = 0,
    dirty = true;
  function draw(ts) {
    frame = 0;
    if (document.hidden || lost) return;
    const interval = 1000 / (center.visible ? (fine ? 32 : 25) : 15);
    if (!dirty && ts < nextFrame) {
      request();
      return;
    }
    // Keep the fractional frame budget on 60 Hz screens, but skip missed frames after a stall.
    nextFrame = (dirty || ts - nextFrame >= interval ? ts : nextFrame) + interval;
    const dt = Math.min((ts - last) / 1000, 0.06);
    last = ts;
    dirty = false;
    if (!paused) {
      clock.value += dt;
      change += dt * 1.1;
    } else change = 1;
    let q = paused ? 1 : Math.min(1, change);
    q = q * q * (3 - 2 * q);
    morph.value.copy(origin).lerp(target, q);
    burst.value = Math.sin(q * Math.PI);
    const t = clock.value,
      rect = area.getBoundingClientRect(),
      w = innerWidth,
      h = innerHeight;
    const visible = rect.bottom > 0 && rect.top < h;
    center.visible = visible;
    scroll.value = Math.min(1, scrollY / h);
    const hh = Math.tan((camera.fov * Math.PI) / 360) * camera.position.z * 2;
    const units = hh / h;
    center.position.set(
      (rect.left + rect.width * 0.5 - w * 0.5) * units,
      (h * 0.5 - rect.top - rect.height * 0.471) * units,
      0
    );
    const size = Math.min(rect.width * 0.91, rect.height * 0.84);
    center.scale.setScalar((units * size) / 5.76);
    amp.value = Math.max(0.62, Math.min(1.35, size / 480));
    const ease = paused ? 1 : 0.12;
    parallax.value.x += (mouseX - parallax.value.x) * ease;
    parallax.value.y += (mouseY - parallax.value.y) * ease;
    yawNow += (yaw - yawNow) * ease;
    tiltNow += (tilt - tiltNow) * ease;
    body.rotation.set(
      0.15 + 0.19 * sin(t * 0.28) + tiltNow + parallax.value.y * 0.17,
      0.18 * sin(t * 0.21) + yawNow + parallax.value.x * 0.24,
      0.2 + 0.11 * sin(t * 0.18) + burst.value * 0.32
    );
    renderer3.render(scene, camera);
    if (!lost && !root.classList.contains("has-scene")) root.classList.add("has-scene");
    if (!paused) request();
  }
  function request() {
    if (!frame && !document.hidden && !lost) frame = requestAnimationFrame(draw);
  }
  function redraw() {
    dirty = true;
    request();
  }
  function fit() {
    const w = innerWidth,
      h = innerHeight;
    px.value = Math.min(devicePixelRatio, fine ? 1.45 : 1.25, Math.sqrt(2200000 / (w * h)));
    renderer3.setPixelRatio(px.value);
    renderer3.setSize(w, h, false);
    res.value.set(w, h);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    redraw();
  }
  function select(i) {
    if (i < 0 || i > 2 || target.getComponent(i) === 1) return;
    origin = morph.value.clone();
    target.set(+(i === 0), +(i === 1), +(i === 2));
    change = 0;
    yaw = 0;
    tilt = 0;
    redraw();
  }
  area.onpointerdown = (e) => {
    if (!e.isPrimary) return;
    down = { x: e.clientX, y: e.clientY, a: yaw, b: tilt };
    area.setPointerCapture(e.pointerId);
  };
  area.onpointermove = (e) => {
    if (down) {
      yaw = down.a + (e.clientX - down.x) * 0.009;
      tilt = down.b + (e.clientY - down.y) * 0.008;
      redraw();
    }
  };
  area.onpointerup = area.onpointercancel = () => {
    down = null;
  };
  window.addEventListener("pointermove", (e) => {
    if (e.pointerType === "mouse" && !paused) {
      mouseX = e.clientX / innerWidth - 0.5;
      mouseY = e.clientY / innerHeight - 0.5;
    }
  });
  window.addEventListener("scroll", redraw, { passive: true });
  window.addEventListener("resize", fit);
  document.addEventListener("visibilitychange", redraw);

  sky.addEventListener("webglcontextlost", (e) => {
    e.preventDefault();
    lost = true;
    root.classList.remove("has-scene");
  });
  sky.addEventListener("webglcontextrestored", () => {
    lost = false;
    fit();
  });
  // A language change can move the artwork without changing its own size.
  const resize = new ResizeObserver(redraw);
  resize.observe(area);
  resize.observe(area.closest(".hero-stage"));
  // The drawer moves the artwork without resizing it, even while paused.
  resize.observe(document.querySelector(".site-header"));
  select(generation);
  change = 1;
  fit();
  return {
    select,
    setPaused(value) {
      paused = value;
      redraw();
    },
  };
}
