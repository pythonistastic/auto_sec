// TEST ONLY: says whether the app could read its settings file (.env.local,
// which tests/cage/live/run.sh writes with a test word; no real secret).
export const dynamic = 'force-dynamic';

export async function GET() {
  return Response.json({ word: process.env.CAGE_TEST_WORD || '' });
}
