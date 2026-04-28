function metricValue(value) {
  if (typeof value === "number") {
    return value.toLocaleString();
  }
  return value;
}

export default function MetricStrip({ metrics, analytics }) {
  const cards = [
    {
      label: "Total Logs",
      value: analytics.total,
      note: "Processed in current memory window"
    },
    {
      label: "Threat Logs",
      value: analytics.threatsCount,
      note: "Confirmed detections"
    },
    {
      label: "Under Review",
      value: metrics.under_review || 0,
      note: "Analyst validation pending"
    },
    {
      label: "Threat Rate",
      value: `${Math.round((analytics.threatRate || 0) * 10000) / 100}%`,
      note: "Threats / processed logs"
    },
    {
      label: "Threat Rules",
      value: metrics.tracked_patterns,
      note: "SQL catalog rules"
    },
    {
      label: "Embeddings",
      value: metrics.embeddings_generated,
      note: "Persisted vector memory"
    },
    {
      label: "Not A Log",
      value: metrics.not_a_log || 0,
      note: "Ignored irrelevant lines"
    }
  ];

  return (
    <section className="metric-strip">
      {cards.map((card) => (
        <article key={card.label} className="metric-card">
          <span>{card.label}</span>
          <strong>{metricValue(card.value)}</strong>
          <p>{card.note}</p>
        </article>
      ))}
    </section>
  );
}
