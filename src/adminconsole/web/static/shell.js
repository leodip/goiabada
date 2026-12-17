// shell.js is the behaviour of the console's page shell, menu_layout.html: the menu button that
// opens the sidebar as a panel on narrow screens, and the user menu in the header. Both are
// disclosures: a button whose aria-expanded says whether what it controls is shown. It also lays
// out the tab bars, wrapping their tabs into rows where they do not fit, and wires the components
// any page of the shell may hold, from utils.js: the copy buttons, the password fields' show/hide
// buttons, the searchable lists, the durations written under their fields and the saves that ask
// first.

// The sidebar panel. While it is open the rest of the page, the skip link included, is inert, so
// neither the keyboard nor a screen reader reaches what is behind it, and focus moves into it;
// Escape, the close button and a click on the backdrop close it, and focus goes back to the menu
// button. On a wide screen the sidebar is always shown and the panel never opens.
function setUpSidebar() {
  const sidebar = document.getElementById("app-sidebar");
  const openButton = document.querySelector("[data-app-menu-open]");
  const closeButton = document.querySelector("[data-app-menu-close]");
  const backdrop = document.querySelector("[data-app-backdrop]");
  const behind = [document.querySelector(".app-body"), document.querySelector(".skip-link")];
  const wide = window.matchMedia("(min-width: 64rem)");
  if (!sidebar || !openButton) {
    return;
  }

  function isOpen() {
    return sidebar.dataset.open === "true";
  }

  function setOpen(open, restoreFocus) {
    sidebar.dataset.open = open ? "true" : "false";
    openButton.setAttribute("aria-expanded", open ? "true" : "false");
    if (backdrop) {
      backdrop.hidden = !open;
    }
    behind.forEach(function (element) {
      if (element) {
        element.inert = open;
      }
    });
    if (open) {
      const first = closeButton || sidebar.querySelector("a, button");
      if (first) {
        first.focus();
      }
    } else if (restoreFocus) {
      openButton.focus();
    }
  }

  openButton.addEventListener("click", function () {
    setOpen(true, false);
  });
  if (closeButton) {
    closeButton.addEventListener("click", function () {
      setOpen(false, true);
    });
  }
  if (backdrop) {
    backdrop.addEventListener("click", function () {
      setOpen(false, true);
    });
  }
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && isOpen()) {
      setOpen(false, true);
    }
  });
  // Crossing the width either way forgets the panel's state, so the sidebar settles where the new
  // width puts it without sliding.
  wide.addEventListener("change", function () {
    if (isOpen()) {
      setOpen(false, false);
    }
    delete sidebar.dataset.open;
  });
}

// The user menu. A click outside it, Escape, or focus moving out of it closes it.
function setUpUserMenu() {
  const button = document.querySelector("[data-user-menu-button]");
  if (!button) {
    return;
  }
  const panel = document.getElementById(button.getAttribute("aria-controls"));
  const menu = button.parentElement;

  function setOpen(open) {
    button.setAttribute("aria-expanded", open ? "true" : "false");
    panel.hidden = !open;
  }

  button.addEventListener("click", function () {
    setOpen(panel.hidden);
  });
  document.addEventListener("click", function (event) {
    if (!panel.hidden && !menu.contains(event.target)) {
      setOpen(false);
    }
  });
  menu.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && !panel.hidden) {
      setOpen(false);
      button.focus();
    }
  });
  menu.addEventListener("focusout", function (event) {
    if (!panel.hidden && event.relatedTarget && !menu.contains(event.relatedTarget)) {
      setOpen(false);
    }
  });
}

// A tab bar whose tabs do not fit on one line: marked data-wrapped, so ui.css wraps them into rows
// of pills rather than letting the bar scroll sideways. Measured at once, so the first frame draws
// the bar as it stays, and again whenever the bar's width changes, with the tabs held on one line
// for the measure, which no frame shows.
function setUpTabBars() {
  document.querySelectorAll(".tab-bar").forEach(function (bar) {
    const measure = function () {
      bar.removeAttribute("data-wrapped");
      bar.style.flexWrap = "nowrap";
      const overflows = bar.scrollWidth > bar.clientWidth + 1;
      bar.style.flexWrap = "";
      if (overflows) {
        bar.dataset.wrapped = "";
      }
    };
    measure();
    new ResizeObserver(measure).observe(bar);
  });
}

setUpSidebar();
setUpUserMenu();
setUpTabBars();
const dismissVerification = document.querySelector("[data-dismiss-verification]");
if (dismissVerification) {
  dismissVerification.addEventListener("click", function () {
    dismissVerification.closest(".notice").remove();
  });
  dismissVerification.hidden = false;
}
setUpCopyButtons();
setUpPasswordToggles();
setUpSearchableSelects();
setUpDurations();
setUpSaveConfirmations();
