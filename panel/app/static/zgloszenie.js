/* GapTally ZAP Panel 0.11 – formularz zgłoszenia: zrzut ekranu karty lub okna i wklejanie zrzutu ze schowka.
   Jedyny skrypt panelu, ładowany tylko na /zgloszenie (CSP script-src 'self' wyłącznie dla tej ścieżki).
   Bez skryptu formularz działa jak zwykłe pole wyboru pliku. Obraz nie opuszcza przeglądarki, dopóki nie wyślesz formularza. */
(function () {
  "use strict";
  var pole = document.getElementById("zrzut");
  var podglad = document.getElementById("zrzut-podglad");
  var info = document.getElementById("zrzut-info");
  var usun = document.getElementById("zrzut-usun");
  var narzedzia = document.getElementById("zrzut-narzedzia");
  var przycisk = document.getElementById("zrob-zrzut");
  var bezJs = document.getElementById("zrzut-bez-js");
  if (!pole || typeof DataTransfer === "undefined") return;

  function ustaw(plik, skad) {
    var dt = new DataTransfer();
    dt.items.add(plik);
    pole.files = dt.files;
    pokaz(plik, skad);
  }

  function pokaz(plik, skad) {
    if (!plik) { podglad.hidden = true; usun.hidden = true; info.textContent = ""; return; }
    var r = new FileReader();
    r.onload = function () { podglad.src = r.result; podglad.hidden = false; };
    r.readAsDataURL(plik);
    usun.hidden = false;
    info.textContent = "Dołączono zrzut " + skad + " (" + Math.round(plik.size / 1024) + " KB). Zostanie wysłany razem z formularzem.";
  }

  pole.addEventListener("change", function () { pokaz(pole.files[0], "z pliku"); });
  usun.addEventListener("click", function () { pole.value = ""; pokaz(null); pole.focus(); });

  // wklejenie obrazu ze schowka (np. po Win+Shift+S) w dowolnym miejscu formularza
  document.addEventListener("paste", function (e) {
    var el = e.target;
    var items = (e.clipboardData && e.clipboardData.items) || [];
    for (var i = 0; i < items.length; i++) {
      if (items[i].kind === "file" && /^image\/(png|jpeg|gif|webp)$/.test(items[i].type)) {
        var f = items[i].getAsFile();
        var nazwa = "zrzut-" + new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19) + "." + f.type.split("/")[1];
        ustaw(new File([f], nazwa, { type: f.type }), "ze schowka");
        if (!(el && (el.tagName === "TEXTAREA" || el.tagName === "INPUT"))) e.preventDefault();
        return;
      }
    }
  });

  narzedzia.hidden = false;
  bezJs.hidden = true;

  if (!(navigator.mediaDevices && navigator.mediaDevices.getDisplayMedia)) {
    przycisk.hidden = true;
    return;
  }

  // jedna klatka z wybranej karty lub okna; udostępnianie kończy się natychmiast po zrobieniu klatki
  przycisk.addEventListener("click", function () {
    info.textContent = "Wybierz w oknie przeglądarki kartę lub okno ze stroną, której dotyczy problem.";
    navigator.mediaDevices.getDisplayMedia({ video: { displaySurface: "browser" }, audio: false,
                                             selfBrowserSurface: "exclude", surfaceSwitching: "exclude",
                                             systemAudio: "exclude", preferCurrentTab: false })
      .then(function (strumien) {
        var wideo = document.createElement("video");
        wideo.muted = true;
        wideo.playsInline = true;
        wideo.srcObject = strumien;
        return wideo.play().then(function () {
          return new Promise(function (ok) { setTimeout(ok, 350); }); // pierwsza klatka bywa pusta
        }).then(function () {
          var c = document.createElement("canvas");
          c.width = wideo.videoWidth;
          c.height = wideo.videoHeight;
          c.getContext("2d").drawImage(wideo, 0, 0);
          strumien.getTracks().forEach(function (t) { t.stop(); });
          return new Promise(function (ok) { c.toBlob(ok, "image/png"); });
        }).catch(function (e) { strumien.getTracks().forEach(function (t) { t.stop(); }); throw e; });
      })
      .then(function (blob) {
        if (!blob) throw new Error("pusty obraz");
        var nazwa = "zrzut-" + new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19) + ".png";
        ustaw(new File([blob], nazwa, { type: "image/png" }), "karty lub okna");
        window.focus();
      })
      .catch(function (e) {
        info.textContent = (e && e.name === "NotAllowedError")
          ? "Anulowano wybór karty. Możesz spróbować ponownie, wkleić zrzut ze schowka albo wybrać plik."
          : "Nie udało się zrobić zrzutu (" + (e && e.message ? e.message : e) + "). Wklej zrzut ze schowka albo wybierz plik.";
      });
  });
})();
