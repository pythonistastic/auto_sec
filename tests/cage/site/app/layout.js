// TEST ONLY (tests/cage/live/run.sh).
export const metadata = { title: 'cage test site' };

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
