// TEST ONLY: a page the site makes again by itself every second (so it writes its own files while it runs).
export const revalidate = 1;

export default function Page() {
  return <p>{new Date().toISOString()}</p>;
}
