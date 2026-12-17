import { useEffect, useId, useRef, useState } from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { bytes, dayLabel, number } from './format';

const metrics = {
  events: { total: 'events', incident: 'incidentEvents', unit: 'events', label: 'Activity events', linked: 'Incident-linked events' },
  volume: { total: 'outboundBytes', incident: 'incidentBytes', unit: 'bytes', label: 'Outbound data', linked: 'Incident-linked data' },
};
const ranges = [{ label: '7 days', days: 7 }, { label: '30 days', days: 30 }, { label: 'All', days: Infinity }];
const MAX_SERIES_TICKS = 4;

function chartScale(maximum, divisions, isVolume) {
  const rawStep = Math.max(maximum / divisions, 1);
  const magnitude = 10 ** Math.floor(Math.log10(rawStep));
  const step = isVolume ? 2 ** Math.ceil(Math.log2(rawStep)) : [1, 2, 2.5, 5, 10]
    .map((value) => value * magnitude).find((value) => value >= rawStep && Number.isInteger(value));
  const ticks = Array.from({ length: Math.ceil(maximum / step) + 1 }, (_, index) => index * step);
  return { limit: ticks.at(-1) || 1, ticks };
}

function usePlotWidth() {
  const ref = useRef(null);
  const [width, setWidth] = useState(680);
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) => setWidth(Math.max(230, Math.floor(entry.contentRect.width))));
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, []);
  return [ref, width];
}

export default function Timeline({ series }) {
  const [range, setRange] = useState(30);
  const [metric, setMetric] = useState('events');
  const [selected, setSelected] = useState(null);
  const [preview, setPreview] = useState(null);
  const [plotRef, width] = usePlotWidth();
  const gradient = useId();
  const data = range === Infinity ? series : series.slice(-range);
  const { total, incident, unit, label, linked } = metrics[metric];
  const isVolume = unit === 'bytes';
  const maximum = data.reduce((max, day) => Math.max(max, day[total]), 0);
  const incidentMaximum = data.reduce((max, day) => Math.max(max, day[incident]), 0);
  const totalScale = chartScale(maximum, MAX_SERIES_TICKS, isVolume);
  const incidentScale = chartScale(incidentMaximum, 2, isVolume);
  const index = preview ?? selected ?? Math.max(0, data.length - 1);
  const day = data[index];
  const left = isVolume ? 74 : 55;
  const right = width - 20;
  const upper = 17;
  const base = 145;
  const lowerUpper = 189;
  const lowerBase = 236;
  const spacing = (right - left) / Math.max(1, data.length);
  const x = (position) => left + (position + 0.5) * spacing;
  const y = (value) => base - (base - upper) * value / totalScale.limit;
  const barY = (value) => lowerBase - (lowerBase - lowerUpper) * value / incidentScale.limit;
  const path = data.map((point, position) => (position === 0 ? 'M' : 'L') + x(position) + ',' + y(point[total])).join(' ');
  const fill = data.length ? path + ' L' + x(data.length - 1) + ',' + base + ' L' + x(0) + ',' + base + ' Z' : '';
  const showTicks = Math.max(1, Math.ceil(data.length / Math.max(2, Math.floor((right - left) / 62))));
  const format = isVolume ? bytes : number.format;

  function chooseDay(position) {
    setPreview(null);
    setSelected(Math.max(0, Math.min(data.length - 1, position)));
  }

  function handleKeys(event) {
    const destinations = { ArrowLeft: index - 1, ArrowRight: index + 1, Home: 0, End: data.length - 1 };
    if (Object.hasOwn(destinations, event.key)) {
      event.preventDefault();
      chooseDay(destinations[event.key]);
    }
  }

  function pointerDay(event) {
    const bounds = event.currentTarget.getBoundingClientRect();
    const position = ((event.clientX - bounds.left) * width / bounds.width - left) / spacing;
    return Math.min(data.length - 1, Math.max(0, Math.floor(position)));
  }

  return <section className="panel chart-panel" aria-labelledby="timeline-title">
    <div className="panel-heading chart-heading">
      <div><h2 id="timeline-title">Activity timeline</h2><p>Daily totals and activity linked to detected incidents.</p></div>
      <div className="segmented" role="group" aria-label="Date range">
        {ranges.map((item) => <button key={item.label} aria-pressed={item.days === range} onClick={() => {
          setRange(item.days); setSelected(null); setPreview(null);
        }}>{item.label}</button>)}
      </div>
    </div>
    <div className="chart-controls">
      <div className="segmented metric-toggle" role="group" aria-label="Chart metric">
        {Object.entries(metrics).map(([key, value]) => <button key={key} aria-pressed={metric === key}
          onClick={() => { setMetric(key); setPreview(null); }}>{value.label}</button>)}
      </div>
    </div>
    <div className="plot" ref={plotRef}>
      {day ? <>
        <div className="plot-interaction" tabIndex={0} onKeyDown={handleKeys} aria-label="Daily chart. Use arrow keys to choose a date.">
          <svg viewBox={'0 0 ' + width + ' 268'} role="img" aria-label={label + ' by date, with a separate series for ' + linked.toLowerCase()}
            onPointerMove={(event) => { if (event.pointerType === 'mouse') setPreview(pointerDay(event)); }}
            onPointerLeave={() => setPreview(null)} onClick={(event) => chooseDay(pointerDay(event))}>
            <defs><linearGradient id={gradient} x2="0" y2="1">
              <stop offset="0%" stopColor="#bdc4fb" stopOpacity=".20" />
              <stop offset="100%" stopColor="#bdc4fb" stopOpacity=".025" />
            </linearGradient></defs>
            {totalScale.ticks.map((tick) => <g key={tick} className="grid-line">
              <line x1={left} x2={right} y1={y(tick)} y2={y(tick)} />
              <text x={left - 9} y={y(tick) + 4} textAnchor="end">{format(tick)}</text>
            </g>)}
            <path d={fill} fill={'url(#' + gradient + ')'} className="chart-fill" />
            <path d={path} className="chart-line" pathLength="1" key={range + metric} />
            <text x={left} y="174" className="incident-axis-title">{linked}</text>
            {incidentScale.ticks.map((tick) => <g key={tick} className="grid-line">
              <line x1={left} x2={right} y1={barY(tick)} y2={barY(tick)} />
              <text x={left - 9} y={barY(tick) + 4} textAnchor="end">{format(tick)}</text>
            </g>)}
            {!incidentMaximum && <text x={left + 8} y="219" className="axis-date">
              No incident-linked activity in this date range
            </text>}
            <g className="chart-bars" key={metric + range}>
              {data.map((point, position) => point[incident] > 0 && <rect key={point.date} className="chart-bar"
                x={x(position) - Math.min(8, spacing * 0.28)} y={barY(point[incident])} rx="2"
                width={Math.min(16, spacing * 0.56)} height={Math.max(1, lowerBase - barY(point[incident]))} />)}
            </g>
            {data.map((point, position) => position % showTicks === 0 &&
              <text key={point.date} className="axis-date" textAnchor={position === 0 ? 'start' : 'middle'}
                x={x(position)} y="258">{dayLabel(point.date)}</text>)}
            <line className="cross-line" x1={x(index)} x2={x(index)} y1={upper} y2={base} />
            <line className="cross-line" x1={x(index)} x2={x(index)} y1={lowerUpper} y2={lowerBase} />
            <circle className="chart-point" cx={x(index)} cy={y(day[total])} r="4.5" />
          </svg>
        </div>
        <div className="chart-readout">
          <div className="day-picker">
            <button aria-label="Previous day" disabled={index === 0} onClick={() => chooseDay(index - 1)}><ChevronLeft size={16} /></button>
            <strong>{dayLabel(day.date)}</strong>
            <button aria-label="Next day" disabled={index === data.length - 1} onClick={() => chooseDay(index + 1)}><ChevronRight size={16} /></button>
          </div>
          <div className="day-values" aria-live={preview === null ? 'polite' : 'off'}>
            <span><i />{format(day[total])} {isVolume ? 'total outbound' : 'total events'}</span>
            <span><i />{format(day[incident])} incident-linked</span>
          </div>
        </div>
      </> : <p className="placeholder">No activity in this date range.</p>}
    </div>
  </section>;
}
