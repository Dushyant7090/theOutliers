export const number = new Intl.NumberFormat('en-US');
const days = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric', timeZone: 'Asia/Kolkata' });
export const dayLabel = (value) => value ? days.format(new Date(value)) : '—';
const localDate = new Intl.DateTimeFormat('sv-SE', { timeZone: 'Asia/Kolkata', dateStyle: 'short' });
export const dateKey = (value) => localDate.format(new Date(value));

export function bytes(value) {
  if (!value) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const power = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
  return (value / 1024 ** power).toLocaleString('en-US', { maximumFractionDigits: power ? 2 : 0 }) + ' ' + units[power];
}
