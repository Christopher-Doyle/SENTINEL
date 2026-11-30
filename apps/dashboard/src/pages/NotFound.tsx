import { Compass } from 'lucide-react';
import { Link } from 'react-router-dom';
import { EmptyState, Panel } from '../components/ui';

export default function NotFoundPage() {
  return (
    <div className="page">
      <Panel>
        <EmptyState
          icon={<Compass size={32} aria-hidden />}
          title="Page not found"
          action={
            <Link className="btn btn-primary" to="/">
              Go to the overview
            </Link>
          }
        >
          This address does not match any SENTINEL view. Check the link or use the navigation.
        </EmptyState>
      </Panel>
    </div>
  );
}
