export { CassetteError, validateCassette, type Cassette, type Frame, type Manifest, type Span, type TrackName } from "./schema";
export { loadCassette, loadManifest, sha256Hex, type Fetcher } from "./integrity";
export { SPEEDS, VcrPlayer, buildTimeline, realScheduler, type PlayerSnapshot, type Scheduler, type Speed, type TimelineItem } from "./player";

/** Where cassettes are served from, honoring the GitHub Pages base path. */
export function cassetteBaseUrl(): string {
  return `${process.env.NEXT_PUBLIC_BASE_PATH ?? ""}/vcr-cassettes`;
}
