(() => {
  const profile = window.PROFILE;
  if (!profile) {
    console.error("config.js 未正确加载。");
    return;
  }

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

  const setText = (name, value) => {
    $$(`[data-profile="${name}"]`).forEach((node) => {
      node.textContent = value ?? "";
    });
  };

  document.title = `${profile.englishName || profile.name} · Developer Profile`;
  const description = $('meta[name="description"]');
  if (description) description.setAttribute("content", profile.bio || "");

  [
    "brand",
    "name",
    "terminalName",
    "handle",
    "role",
    "bio",
    "location",
    "email",
    "status",
    "focus",
    "learning",
    "joined",
    "aboutOne",
    "aboutTwo",
    "nowTitle",
    "nowText",
  ].forEach((name) => setText(name, profile[name]));

  $$("[data-link='github']").forEach((link) => {
    link.href = profile.github || "#";
  });
  $$("[data-link='website']").forEach((link) => {
    link.href = profile.website || profile.github || "#";
  });
  $$("[data-link='email']").forEach((link) => {
    link.href = `mailto:${profile.email || ""}`;
  });

  $$("[data-code]").forEach((node) => {
    const key = node.dataset.code;
    node.textContent = JSON.stringify(profile[key] || "");
  });

  const avatar = $("#profileAvatar");
  if (avatar && profile.avatar) avatar.src = profile.avatar;

  const socialLinks = $("#socialLinks");
  if (socialLinks) {
    (profile.socials || []).forEach((social) => {
      const link = document.createElement("a");
      link.href = social.url;
      link.textContent = social.label;
      if (!social.url.startsWith("mailto:")) {
        link.target = "_blank";
        link.rel = "noreferrer";
      }
      socialLinks.append(link);
    });
  }

  const skillCloud = $("#skillCloud");
  if (skillCloud) {
    (profile.skills || []).forEach((skill) => {
      const chip = document.createElement("span");
      chip.className = "skill-chip";
      chip.textContent = skill;
      skillCloud.append(chip);
    });
  }

  const projectGrid = $("#projectGrid");
  const accentMap = {
    cyan: "rgba(103, 232, 249, .18)",
    violet: "rgba(180, 156, 255, .17)",
    mint: "rgba(116, 240, 189, .16)",
    rose: "rgba(232, 121, 165, .18)",
  };

  if (projectGrid) {
    const projects = profile.projects || [];
    projects.forEach((project, index) => {
      const card = document.createElement("article");
      card.className = "project-card reveal";
      card.style.setProperty(
        "--project-accent",
        accentMap[project.accent] || accentMap.cyan,
      );

      const number = document.createElement("span");
      number.className = "project-index";
      number.textContent = `PROJECT / ${String(index + 1).padStart(2, "0")}`;

      const title = document.createElement("h3");
      title.textContent = project.title;

      const copy = document.createElement("p");
      copy.textContent = project.description;

      const footer = document.createElement("div");
      footer.className = "project-footer";

      const dot = document.createElement("span");
      dot.className = "language-dot";

      const language = document.createElement("span");
      language.textContent = project.language;

      const stars = document.createElement("span");
      stars.textContent = `★ ${project.stars}`;

      const link = document.createElement("a");
      link.className = "project-link";
      link.href = project.url || "#";
      link.target = "_blank";
      link.rel = "noreferrer";
      link.textContent = "查看 ↗";

      footer.append(dot, language, stars, link);
      card.append(number, title, copy, footer);
      projectGrid.append(card);
    });

    if (projects.length === 0) {
      const empty = document.createElement("div");
      empty.className = "project-empty reveal";
      const marker = document.createElement("span");
      marker.className = "project-empty-mark";
      marker.textContent = "{ }";
      const title = document.createElement("h3");
      title.textContent = "公开项目正在准备中";
      const copy = document.createElement("p");
      copy.textContent =
        "GitHub 暂时没有公开仓库。以后创建新项目，这里会变成你的作品展示区。";
      const link = document.createElement("a");
      link.href = profile.github || "#";
      link.target = "_blank";
      link.rel = "noreferrer";
      link.textContent = "先看看 GitHub →";
      empty.append(marker, title, copy, link);
      projectGrid.append(empty);
    }
  }

  const activityList = $("#activityList");
  if (activityList) {
    (profile.activity || []).forEach((activity) => {
      const item = document.createElement("article");
      item.className = "activity-item";

      const marker = document.createElement("span");
      marker.className = "activity-marker";

      const body = document.createElement("div");
      const title = document.createElement("h3");
      title.textContent = activity.title;
      const copy = document.createElement("p");
      copy.textContent = activity.description;
      const date = document.createElement("span");
      date.className = "activity-date";
      date.textContent = activity.date;
      body.append(title, copy, date);

      const tag = document.createElement("span");
      tag.className = "activity-tag";
      tag.textContent = activity.tag;

      item.append(marker, body, tag);
      activityList.append(item);
    });
  }

  const metricFormat = {
    repos: (value) => String(value),
    followers: (value) => String(value),
    stars: (value) => String(value),
    contributions: (value) => `${value}+`,
  };

  const animateMetric = (node) => {
    const key = node.dataset.metric;
    const target = Number(profile.stats?.[key] ?? 0);
    const format = metricFormat[key] || String;
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduceMotion || target === 0) {
      node.textContent = format(target);
      return;
    }

    const start = performance.now();
    const duration = 900;
    const tick = (now) => {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      node.textContent = format(Math.round(target * eased));
      if (progress < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  };

  const metricsSection = $(".metrics");
  if (metricsSection && "IntersectionObserver" in window) {
    const metricObserver = new IntersectionObserver(
      (entries) => {
        if (!entries.some((entry) => entry.isIntersecting)) return;
        $$("[data-metric]").forEach(animateMetric);
        metricObserver.disconnect();
      },
      { threshold: 0.3 },
    );
    metricObserver.observe(metricsSection);
  } else {
    $$("[data-metric]").forEach(animateMetric);
  }

  const root = document.documentElement;
  const storedTheme = localStorage.getItem("profile-theme");
  if (storedTheme === "light" || storedTheme === "dark") {
    root.dataset.theme = storedTheme;
  }
  $("#themeToggle")?.addEventListener("click", () => {
    root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
    localStorage.setItem("profile-theme", root.dataset.theme);
  });

  let toastTimer;
  const showToast = (message) => {
    const toast = $("#toast");
    if (!toast) return;
    toast.textContent = message;
    toast.classList.add("visible");
    clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => toast.classList.remove("visible"), 1900);
  };

  $("#copyEmail")?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(profile.email);
      showToast("邮箱已复制");
    } catch {
      const area = document.createElement("textarea");
      area.value = profile.email;
      document.body.append(area);
      area.select();
      document.execCommand("copy");
      area.remove();
      showToast("邮箱已复制");
    }
  });

  const revealObserver =
    "IntersectionObserver" in window
      ? new IntersectionObserver(
          (entries) => {
            entries.forEach((entry) => {
              if (!entry.isIntersecting) return;
              entry.target.classList.add("visible");
              revealObserver.unobserve(entry.target);
            });
          },
          { threshold: 0.08 },
        )
      : null;

  $$(".reveal").forEach((node, index) => {
    node.style.transitionDelay = `${Math.min(index % 4, 3) * 55}ms`;
    if (revealObserver) revealObserver.observe(node);
    else node.classList.add("visible");
  });

  const sections = $$("main section[id]");
  const navLinks = $$("[data-nav]");
  const setActiveNav = () => {
    let activeId = "";
    sections.forEach((section) => {
      if (section.getBoundingClientRect().top <= 170) activeId = section.id;
    });
    navLinks.forEach((link) => {
      link.classList.toggle("active", link.getAttribute("href") === `#${activeId}`);
    });
  };

  const header = $("#siteHeader");
  const backToTop = $("#backToTop");
  const onScroll = () => {
    header?.classList.toggle("scrolled", window.scrollY > 22);
    backToTop?.classList.toggle("visible", window.scrollY > 600);
    setActiveNav();
  };
  window.addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  backToTop?.addEventListener("click", () => {
    window.scrollTo({ top: 0, behavior: "smooth" });
  });

  const pointerGlow = $("#pointerGlow");
  if (pointerGlow && window.matchMedia("(pointer: fine)").matches) {
    window.addEventListener(
      "pointermove",
      (event) => {
        pointerGlow.style.left = `${event.clientX}px`;
        pointerGlow.style.top = `${event.clientY}px`;
      },
      { passive: true },
    );
  }

  const year = $("#year");
  if (year) year.textContent = new Date().getFullYear();
})();
