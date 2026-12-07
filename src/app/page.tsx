import { redirect } from 'next/navigation';
import { getSessionUser } from '@/lib/session';

export default async function HomePage() {
  const user = await getSessionUser();
  if (user) {
    redirect('/decks');
  }
  redirect('/login');
}
