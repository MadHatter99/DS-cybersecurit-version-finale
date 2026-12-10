/*
 * app.js — version durcie de VaultMart
 * ------------------------------------
 * [FIX: XSS / CSP] Tout le comportement côté client vit dans ce fichier externe
 * pour que la Content-Security-Policy puisse être `script-src 'self'` sans
 * 'unsafe-inline' et sans gestionnaires d'événements en ligne dans les templates.
 */
document.addEventListener("DOMContentLoaded", function () {
  /* Les formulaires destructifs demandent une confirmation via un attribut
     data (remplace l'ancien onclick="return confirm(...)" en ligne). */
  document.querySelectorAll("[data-confirm]").forEach(function (el) {
    var message = el.getAttribute("data-confirm");
    var form = el.closest("form");
    if (!form) return;
    form.addEventListener("submit", function (event) {
      if (!window.confirm(message)) {
        event.preventDefault();
      }
    });
  });

  /* Bouton « Imprimer / Enregistrer en PDF » de la facture
     (remplace onclick="window.print()"). */
  var printBtn = document.getElementById("printBtn");
  if (printBtn) {
    printBtn.addEventListener("click", function () {
      window.print();
    });
  }
});
