import type { ReactNode } from "react";
import { dataNotice, listState } from "@/lib/display";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/misc";

export type ListQuery = {
  data: unknown;
  error: string | null;
  loading: boolean;
  fetching: boolean;
  updatedAt: number;
  reload: () => Promise<void>;
};

function NoticeLine({ text, query }: { text: string; query: ListQuery }) {
  return (
    <div className="mb-4 flex flex-wrap items-center gap-3 text-sm">
      <span role="status">{text}</span>
      <Button type="button" variant="secondary" disabled={query.fetching} onClick={query.reload}>Retry</Button>
    </div>
  );
}

/** For a list the page draws itself: "Data unavailable." or "Refresh failed. Showing data from …" with Retry; nothing while loading or when current. */
export function ListNotice({ query }: { query: ListQuery }) {
  const state = listState(query.data, query.loading, query.error !== null);
  if (state !== "unavailable" && state !== "stale") return null;
  return <NoticeLine text={dataNotice(false, true, state === "stale", query.updatedAt)} query={query} />;
}

/** For a list a form needs (scopes, libraries): "<what> could not be loaded." with Retry when it failed; nothing otherwise. */
export function LoadNotice({ query, what }: { query: ListQuery; what: string }) {
  if (listState(query.data, query.loading, query.error !== null) !== "unavailable") return null;
  return <NoticeLine text={`${what} could not be loaded.`} query={query} />;
}

/** The list arrived (it may be empty). Only then may a form say that nothing usable exists. */
export const loaded = (query: ListQuery) => Array.isArray(query.data);

/** True only for a list that was loaded and is empty. A list that could not be loaded is never shown as "none yet". */
export const isEmptyList = (query: ListQuery) => listState(query.data, query.loading, query.error !== null) === "empty";

/** The same notice for a single object (a matrix, a set of statistics). */
export function DataNotice({ query }: { query: ListQuery }) {
  const has = query.data !== null && typeof query.data === "object" && !Array.isArray(query.data);
  const text = dataNotice(query.loading, query.error !== null, has, query.updatedAt);
  return text ? <NoticeLine text={text} query={query} /> : null;
}

/** Still waiting for the first answer: show a placeholder. False once the first load has failed, so a placeholder never spins forever. */
export const waiting = (query: ListQuery) => query.data == null && query.error === null;

export default function ListDisplay({ query, empty, children }: {
  query: ListQuery;
  empty: ReactNode;
  children: (rows: any[]) => ReactNode;
}) {
  const state = listState(query.data, query.loading, query.error !== null);
  if (state === "loading") return <div role="status"><span className="sr-only">Loading records…</span><Skeleton className="h-24" /></div>;
  if (state === "empty") return <>{empty}</>;
  return (
    <>
      <ListNotice query={query} />
      {state !== "unavailable" && Array.isArray(query.data) && children(query.data)}
    </>
  );
}
