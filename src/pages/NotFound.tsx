import { Link } from 'react-router-dom';
import { Mascot } from '@/components/Mascot';
import { Button } from '@/components/ui';

export function NotFound() {
  return (
    <div className="grid place-items-center py-24 text-center">
      <Mascot size={140} mood="wow" />
      <h1 className="mt-6 font-display text-3xl font-bold text-ink">404: host unreachable</h1>
      <p className="mt-2 text-muted">This page is out of scope. Nothing to see here, not even with <code className="font-mono">ls -la</code>.</p>
      <Link to="/" className="mt-6">
        <Button variant="primary">Back to base</Button>
      </Link>
    </div>
  );
}
