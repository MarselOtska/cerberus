import { redirect } from 'next/navigation';

// The landing page is S19's; until then the root is the docs.
export default function Home() {
  redirect('/docs');
}
