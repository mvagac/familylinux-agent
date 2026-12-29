// The "blocked" page: the site comes after the # (set by background.js).
const site = decodeURIComponent(location.hash.slice(1));
if (site) {
  document.getElementById('title').textContent = site + ' is blocked';
  document.title = site + ' – FamilyLinux';
}
