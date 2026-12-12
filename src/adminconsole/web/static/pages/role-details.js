// role-details.js is a role's Details page's behaviour: the clients to tick show only while
// Selected clients is chosen. A save of All clients clears them, so they would mean nothing.

const selectedClients = document.getElementById("visibilitySelectedClients");
const clientsSection = document.getElementById("visibleClientsSection");

function showClients() {
  if (!selectedClients || !clientsSection) {
    return;
  }
  clientsSection.hidden = !selectedClients.checked;
}

document.querySelectorAll('input[name="visibility"]').forEach(function (choice) {
  choice.addEventListener("change", showClients);
});
// pageshow comes after the browser restores the form, as on Back, which fires no change.
window.addEventListener("pageshow", showClients);
showClients();
