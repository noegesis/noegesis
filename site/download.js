(() => {
  "use strict";
  const $ = (s) => document.querySelector(s),
    paths = {
      down: "M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5",
      trophy: "M6 3h12v5a6 6 0 0 1-12 0zM6 5H2v2a5 5 0 0 0 5 5m11-7h4v2a5 5 0 0 1-5 5m-5 2v6m-5 1h10",
      shield: "M12 2 3.5 5v6q0 7 8.5 11 8.5-4 8.5-11V5zM8 12l3 3 5-6",
      globe: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0zM2 12h20M12 2q-9 10 0 20 9-10 0-20",
      pc: "M3 4h18v13H3zM12 17v4m-5 0h10",
      box: "M12 2 3 7v10l9 5 9-5V7zM3 7l9 5 9-5M12 12v10M7.5 4.5l9 5",
      nodes: "M12 9v4M5 16v-3h14v3M9 3h6v6H9zM2 16h6v5H2zm14 0h6v5h-6z",
      error: "M12 3 2 21h20zM12 9v5m0 3v.3",
    };
  const icon = (k) =>
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="' +
    paths[k] +
    '"/></svg>';
  document.querySelectorAll("[data-i]").forEach((e) => (e.outerHTML = icon(e.dataset.i)));
  const params = new URLSearchParams(location.search);
  const english = params.get("lang") === "en";
  const t = (zh, en) => (english ? en : zh);
  const catalog = window.NoegesisModels;
  const { models } = catalog;
  const requested = catalog.requestedGeneration(params);
  const model = requested === null ? models.at(-1) : models.find((m) => m.id === requested);
  const language = new URL(location.href);
  language.searchParams.set("lang", t("en", "zh"));
  $("#language").href = language.href;
  $("#language").textContent = t("EN", "中文");
  $("#language").lang = t("en", "zh-CN");
  if (english) {
    document.documentElement.lang = "en";
    document.querySelectorAll("[data-en]").forEach((el) => (el.textContent = el.dataset.en));
  }
  for (const m of models) {
    const a = document.createElement("a");
    const u = new URL(location.href);
    u.searchParams.set("gen", m.id);
    u.hash = "";
    a.href = u.href;
    a.textContent = m.id ? t("第 " + m.id + " 代", "Gen " + m.id) : t("创世模型", "Genesis");
    if (m === model) a.setAttribute("aria-current", "page");
    $("#versions").append(a);
  }
  if (location.hash === "#node") $("#node").open = true;
  $("#nodeGuide").onclick = () => {
    $("#node").open = true;
  };
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
  if (!model) {
    for (const link of document.querySelectorAll(".brand, #try, #explore, .exp")) {
      const url = new URL(link.href);
      url.search = location.search;
      link.href = url.href;
    }
    document.title = $("#title").textContent = t("未找到该版本", "Version unavailable");
    $("#missing").hidden = false;
    $(".art").hidden = true;
    return;
  }
  const { id, epoch, bytes, name, before, after } = model;
  $("#info").hidden = $("#proof").hidden = $("#verifyAgain").hidden = false;
  $("#title").innerHTML = id
    ? t("第 <em>" + id + "</em> 代冠军模型", "Generation <em>" + id + "</em>")
    : t("创世模型", "Genesis model");
  document.title = $("#title").textContent + " · Noegesis";
  $("#epoch").textContent = id
    ? t("历史测试网 · 第 " + epoch + " 期", "Archive · Epoch " + epoch)
    : t("历史测试网 · 起点", "Archive · Baseline");
  $("#score").textContent = id
    ? t("同卷预测损失下降 ", "Loss down ") + ((1 - after / before) * 100).toFixed(2) + "%"
    : "8.000 bpb";
  $("#about").textContent = [
    t(
      "它认为每个字节出现的机会相同。后续模型从这里开始挑战。",
      "Each byte is equally likely. This is the starting point for new models."
    ),
    t(
      "它看上一个字节，猜下一个字节。你可以下载它，试着改进它的预测。",
      "This model uses the previous byte to predict the next one. Download it to try improving its predictions."
    ),
    t(
      "它根据前文预测下一个字节。你可以先试一段文字，再下载模型继续改进。",
      "This small model predicts the next byte from context. Try a sentence or download the model to improve it."
    ),
  ][id];
  const lang = t("zh", "en");
  $(".brand").href = "/?gen=" + id + "&lang=" + lang;
  $("#try").href = $("#trial").href = "/?gen=" + id + "&lang=" + lang + "#playground";
  $("#explore").href = $(".exp").href = "explorer.html?gen=" + id + "&lang=" + lang + "#lineage";
  $("#spec").textContent =
    ["Uniform", "KN-Bigram", "NeuralSSM-d32"][id] + " · .noe v2 · " + (bytes / 1024).toFixed(1) + " KiB · MIT";
  $("#mirror").href =
    "https://raw.githubusercontent.com/noegesis/noegesis/5aad7076ae19c0c443288ff98f6c044124768187/site/" + model.file;
  $("#showProof").onclick = () => {
    $("#proof").open = true;
  };
  for (const [key, value] of [
    [t("测试网与代次", "Network and generation"), catalog.network + " / Gen " + id + " / " + name],
    [t("创世区块", "Genesis hash"), catalog.genesis],
    [t("同卷预测损失", "Paired loss"), (id ? before.toFixed(3) + " → " : "") + after.toFixed(3) + " bpb"],
    ["ArchHash", model.expectedArch],
    [t("快照权重指纹（旧算法）", "Snapshot weight root (legacy)"), model.legacyRoot],
    ["WeightRootV2", model.expectedWRoot],
    ["SHA-256", model.sha256],
  ]) {
    const dt = document.createElement("dt"),
      dd = document.createElement("dd"),
      code = document.createElement("code");
    dt.textContent = key;
    code.textContent = value;
    dd.append(code);
    $("#hashes").append(dt, dd);
  }

  function status(el, msg, kind = "") {
    el.hidden = false;
    el.className = "status " + kind;
    el.innerHTML = kind ? icon(kind === "fail" ? "error" : "shield") : "";
    el.append(document.createTextNode(msg));
  }
  const state = $("#state"),
    download = $("#download"),
    input = $("#file"),
    result = $("#result");
  const check = $("#check");
  function revealVerification() {
    const end = (result.hidden ? state : result).getBoundingClientRect().bottom;
    const height = window.visualViewport?.height ?? window.innerHeight;
    const start = [$("#versions"), $("#title"), check].find(
      (el) => end - el.getBoundingClientRect().top <= height - 36
    ) ?? check;
    if (start.getBoundingClientRect().top < 0 || end > height) {
      start.scrollIntoView({ block: "start" });
    }
  }
  if (location.hash === "#check") {
    window.addEventListener("load", () => requestAnimationFrame(revealVerification), { once: true });
  }

  let verified = null;
  async function load() {
    download.disabled = true;
    status(state, t("正在核对官网文件…", "Checking the website copy…"));
    try {
      const response = await fetch(model.file, { cache: "no-cache", signal: AbortSignal.timeout(15000) });
      if (!response.ok) throw Error();
      const buf = await response.arrayBuffer();
      if (!(await catalog.verify(model, buf, NoegesisVM))) {
        status(state, t("官网文件与公开记录不符，已停止下载。", "File mismatch. Download blocked."), "fail");
        return;
      }
      // Save exactly these verified bytes, never a second request to a mutable URL.
      verified = new Blob([buf], { type: "application/octet-stream" });
      status(state, t("官网副本已核对，与所选存档一致。", "Website copy matches the selected archive."), "ok");
    } catch {
      status(
        state,
        t(
          "暂时无法核对官网副本。可从 GitHub 下载后在此验证。",
          "Website copy unavailable. Download from GitHub and check it here."
        ),
        "fail"
      );
    } finally {
      if (!verified) download.querySelector("span").textContent = t("重新检查", "Retry");
      download.disabled = false;
    }
    if (verified) download.querySelector("span").textContent = t("下载模型", "Download");
  }
  download.onclick = () => {
    if (!verified) return load();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(verified);
    a.download = "noegesis-testnet-1-gen" + id + ".noe";
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 30000);
    status(
      state,
      t("已发起下载，文件来自已校验的官网副本。", "Download started from the checked website copy."),
      "ok"
    );
  };
  $("#verifyAgain").onclick = check.onclick = () => input.click();
  input.onchange = async () => {
    const file = input.files[0];
    if (!file) return;
    input.value = "";
    check.disabled = $("#verifyAgain").disabled = true;
    status(result, t("正在本机核对…", "Checking locally…"));
    revealVerification();
    try {
      const ok = file.size === bytes && (await catalog.verify(model, await file.arrayBuffer(), NoegesisVM));
      if (ok)
        status(result, t("验证通过，所选文件与本代公开副本一致。", "Local file matches this generation."), "ok");
      else
        status(
          result,
          t("文件与本代存档不一致。请核对网络和代次，本地训练的模型需用节点证明验真。", "Archive mismatch. Check the network and generation. Verify locally trained models with a node proof."),
          "fail"
        );
    } catch {
      status(
        result,
        t("无法验证文件，请检查浏览器和文件权限。", "Cannot verify. Check file permissions and browser support."),
        "fail"
      );
    } finally {
      check.disabled = $("#verifyAgain").disabled = false;
      revealVerification();
    }
  };
  load();
})();
