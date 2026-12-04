// LAB ONLY.
export const metadata = { title: 'lab site' };

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
