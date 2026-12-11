import React, { useMemo, useState } from 'react';
import type { AttackFlow } from '../types/soc';
import { formatTimeAgo, SEVERITY_META, SeverityIndicator } from './SocPrimitives';

interface Props {
  flows: AttackFlow[];
  isDemo: boolean;
}

const VIEW_W = 960;
const VIEW_H = 440;

function project([lon, lat]: [number, number]): [number, number] {
  const x = ((lon + 180) / 360) * VIEW_W;
  const y = ((90 - lat) / 180) * VIEW_H;
  return [x, y];
}

// Simplified clean continental landmass paths in equirectangular projection (960x440)
const CONTINENT_PATHS = [
  // North America
  'M 65 72 L 155 58 L 240 62 L 295 85 L 285 130 L 250 155 L 222 185 L 210 218 L 195 225 L 175 198 L 145 170 L 118 135 L 92 108 Z',
  // Greenland
  'M 325 32 L 388 26 L 408 55 L 368 84 L 335 72 Z',
  // South America
  'M 225 228 L 278 228 L 325 262 L 312 315 L 282 365 L 258 398 L 242 382 L 245 330 L 225 280 Z',
  // Europe
  'M 442 68 L 520 56 L 560 72 L 555 112 L 515 128 L 478 130 L 450 116 L 444 92 Z',
  // Africa
  'M 442 142 L 518 140 L 564 176 L 585 215 L 566 268 L 538 325 L 502 332 L 485 285 L 468 232 L 435 195 Z',
  // Asia
  'M 552 60 L 660 52 L 778 65 L 842 94 L 826 142 L 788 182 L 745 208 L 705 224 L 664 195 L 622 186 L 574 166 L 550 128 Z',
  // Japan / Maritime SE Asia
  'M 822 135 L 844 132 L 846 164 L 826 172 Z M 730 225 L 775 232 L 792 252 L 742 252 Z',
  // Australia
  'M 762 288 L 842 282 L 874 316 L 860 362 L 808 366 L 764 342 Z',
];

export const GlobalAttackMap: React.FC<Props> = ({ flows, isDemo }) => {
  const [rangeHours, setRangeHours] = useState<number>(24);
  const [selectedId, setSelectedId] = useState<string | null>(flows[0]?.id ?? null);

  const filteredFlows = useMemo(() => {
    const cutoff = Date.now() - rangeHours * 3_600_000;
    return flows.filter((f) => {
      const ts = Date.parse(f.timestamp);
      return Number.isNaN(ts) || ts >= cutoff;
    });
  }, [flows, rangeHours]);

  const selectedFlow =
    filteredFlows.find((f) => f.id === selectedId) || filteredFlows[0] || null;

  return (
    <section
      aria-label="Global Attack Map"
      className="bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden"
    >
      <div className="px-5 py-3.5 border-b border-[#202A38] flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-[#F4F7FB]">
            Global Attack Map {isDemo && <span className="text-xs font-mono text-[#FFA940] ml-2">DEMO DATA</span>}
          </h2>
          <p className="text-xs text-[#8995A7]">
            Source-to-destination threat vectors and animated telemetry paths
          </p>
        </div>

        <div className="flex items-center gap-1 p-0.5 rounded-md bg-[#080C12] border border-[#202A38]">
          {[
            { label: '1h', hours: 1 },
            { label: '6h', hours: 6 },
            { label: '24h', hours: 24 },
            { label: '7d', hours: 168 },
          ].map((opt) => (
            <button
              key={opt.label}
              type="button"
              onClick={() => setRangeHours(opt.hours)}
              className={`px-2.5 py-1 text-xs font-mono rounded transition-colors whitespace-nowrap ${
                rangeHours === opt.hours
                  ? 'bg-[#151D29] text-[#F4F7FB] border border-[#2589FF]/50'
                  : 'text-[#8995A7] hover:text-[#F4F7FB] border border-transparent'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12">
        <div className="xl:col-span-8 relative bg-[#080C12] p-3">
          <svg
            viewBox={`0 0 ${VIEW_W} ${VIEW_H}`}
            className="w-full h-[280px] sm:h-[330px] block"
            role="img"
            aria-label="Interactive global security event map"
          >
            {/* Latitude / Longitude coordinate grid */}
            {[88, 176, 264, 352].map((y) => (
              <line
                key={`lat-${y}`}
                x1={0}
                y1={y}
                x2={VIEW_W}
                y2={y}
                stroke="#151D29"
                strokeWidth="1"
              />
            ))}
            {[160, 320, 480, 640, 800].map((x) => (
              <line
                key={`lon-${x}`}
                x1={x}
                y1={0}
                x2={x}
                y2={VIEW_H}
                stroke="#151D29"
                strokeWidth="1"
              />
            ))}

            {/* Continental silhouettes */}
            {CONTINENT_PATHS.map((d, idx) => (
              <path
                key={idx}
                d={d}
                fill="#101722"
                stroke="#202A38"
                strokeWidth="1.2"
              />
            ))}

            {/* Animated attack curves */}
            {filteredFlows.map((flow) => {
              const [sx, sy] = project(flow.sourceCoords);
              const [dx, dy] = project(flow.destCoords);
              const mx = (sx + dx) / 2;
              const my = Math.min(sy, dy) - Math.min(90, Math.hypot(dx - sx, dy - sy) * 0.25);
              const color = SEVERITY_META[flow.severity].hex;
              const isSelected = selectedFlow?.id === flow.id;

              return (
                <g key={flow.id}>
                  <path
                    d={`M ${sx} ${sy} Q ${mx} ${my} ${dx} ${dy}`}
                    fill="none"
                    stroke={color}
                    strokeOpacity={isSelected ? 0.95 : 0.45}
                    strokeWidth={isSelected ? 2.2 : 1.4}
                    className="soc-arc-animated"
                  />
                  {/* Source origin marker */}
                  <circle
                    cx={sx}
                    cy={sy}
                    r={isSelected ? 6 : 4.5}
                    fill={color}
                    stroke="#050505"
                    strokeWidth="1.5"
                    className="cursor-pointer"
                    onClick={() => setSelectedId(flow.id)}
                  />
                  {/* Destination asset marker */}
                  <circle
                    cx={dx}
                    cy={dy}
                    r={isSelected ? 5 : 3.5}
                    fill="#2589FF"
                    stroke="#050505"
                    strokeWidth="1.5"
                    className="cursor-pointer"
                    onClick={() => setSelectedId(flow.id)}
                  />
                </g>
              );
            })}
          </svg>

          {filteredFlows.length === 0 && (
            <div className="absolute inset-0 flex items-center justify-center bg-[#080C12]/80">
              <div className="text-center space-y-1 px-4">
                <p className="text-sm font-medium text-[#F4F7FB]">No geo-located events in this range</p>
                <p className="text-xs text-[#8995A7]">
                  Connect live Suricata / Wazuh geo-IP feeds or switch to Demo Data to inspect attack paths.
                </p>
              </div>
            </div>
          )}
        </div>

        {/* Event Inspector Panel */}
        <div className="xl:col-span-4 border-t xl:border-t-0 xl:border-l border-[#202A38] p-4 flex flex-col justify-between gap-4 bg-[#101722]">
          {selectedFlow ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <SeverityIndicator severity={selectedFlow.severity} />
                <span className="text-xs font-mono text-[#8995A7] tabular-nums">
                  {formatTimeAgo(selectedFlow.timestamp)}
                </span>
              </div>
              <div>
                <h3 className="text-sm font-semibold text-[#F4F7FB]">
                  {selectedFlow.attackType} Vector
                </h3>
                <p className="text-xs text-[#8995A7] mt-0.5">
                  {selectedFlow.sourceCity}, {selectedFlow.sourceCountry} &rarr;{' '}
                  {selectedFlow.destCity}, {selectedFlow.destCountry}
                </p>
              </div>

              <dl className="grid grid-cols-2 gap-y-2.5 gap-x-3 pt-2 border-t border-[#202A38] text-xs">
                <div>
                  <dt className="text-[#8995A7]">Source IP</dt>
                  <dd className="font-mono text-[#F4F7FB] mt-0.5">{selectedFlow.sourceIp}</dd>
                </div>
                <div>
                  <dt className="text-[#8995A7]">Destination IP</dt>
                  <dd className="font-mono text-[#F4F7FB] mt-0.5">{selectedFlow.destinationIp}</dd>
                </div>
                <div>
                  <dt className="text-[#8995A7]">Events Correlated</dt>
                  <dd className="font-mono text-[#F4F7FB] tabular-nums mt-0.5">
                    {selectedFlow.eventsCount}
                  </dd>
                </div>
                <div>
                  <dt className="text-[#8995A7]">MITRE ATT&CK</dt>
                  <dd className="font-mono text-[#2589FF] mt-0.5">{selectedFlow.mitreTechnique}</dd>
                </div>
              </dl>
            </div>
          ) : (
            <div className="text-xs text-[#8995A7]">Select a vector on the map to inspect event details.</div>
          )}

          {/* Vector selector list */}
          <div className="space-y-1.5 pt-3 border-t border-[#202A38]">
            <div className="text-[11px] font-medium text-[#8995A7]">Active Event Paths ({filteredFlows.length})</div>
            <div className="max-h-[140px] overflow-y-auto space-y-1 pr-1">
              {filteredFlows.map((flow) => (
                <button
                  key={flow.id}
                  type="button"
                  onClick={() => setSelectedId(flow.id)}
                  className={`w-full text-left px-2.5 py-1.5 rounded text-xs flex items-center justify-between gap-2 transition-colors ${
                    selectedFlow?.id === flow.id
                      ? 'bg-[#151D29] text-[#F4F7FB] border border-[#2589FF]/40'
                      : 'text-[#8995A7] hover:bg-[#151D29]/60 border border-transparent'
                  }`}
                >
                  <span className="truncate">
                    {flow.sourceCountry} &rarr; {flow.destCountry}
                  </span>
                  <span className="font-mono text-[11px] tabular-nums shrink-0 text-[#F4F7FB]">
                    {flow.eventsCount}
                  </span>
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
