function renderChart(id, type, title) {
  const el = document.getElementById(id);
  if (!el) return;
  const labels = JSON.parse(el.dataset.labels || '[]');
  const values = JSON.parse(el.dataset.values || '[]');
  new Chart(el, {type, data: {labels, datasets: [{label: title, data: values, backgroundColor: ['#7f1d1d','#dc2626','#f59e0b','#2563eb','#64748b','#16a34a']}]}, options: {responsive: true, plugins: {legend: {position: 'bottom'}, title: {display: true, text: title}}}});
}
renderChart('severityChart', 'doughnut', 'Severity Distribution');
renderChart('categoryChart', 'bar', 'Threat Categories');
