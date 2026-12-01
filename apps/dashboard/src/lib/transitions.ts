import { useEffect, useLayoutEffect } from 'react';
import { flushSync } from 'react-dom';
import { useLocation, useNavigate, type NavigateFunction } from 'react-router-dom';

/*
 * Page transitions with the View Transitions API.
 *
 * The app uses the declarative <BrowserRouter>, where React Router's own `viewTransition` option
 * does not apply, so navigation is wrapped here. The update callback returns a promise that
 * settles once the new route has committed to the DOM (useSettleViewTransition, called from the
 * shell's layout effect), so the browser snapshots the real new page rather than the old one.
 * Browsers without the API, and users who ask for reduced motion, get plain navigation.
 */

let settle: (() => void) | null = null;

function reducedMotion(): boolean {
  return typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

export function canTransition(): boolean {
  return typeof document !== 'undefined' && typeof document.startViewTransition === 'function' && !reducedMotion();
}

export function transitionTo(navigate: NavigateFunction, to: string): void {
  if (!canTransition()) {
    navigate(to);
    return;
  }
  document.startViewTransition(
    () =>
      new Promise<void>((resolve) => {
        const finish = () => {
          window.clearTimeout(timer);
          settle = null;
          resolve();
        };
        // Never hold the page frozen: if the route is slow to commit, animate whatever is there.
        const timer = window.setTimeout(finish, 450);
        settle = finish;
        navigate(to);
      }),
  );
}

/**
 * Runs a synchronous DOM update as a view transition. `kind` is exposed as data-vt on <html>
 * while it runs, so CSS can choose a different animation (the theme switch cross-fades instead
 * of blurring the page).
 */
export function withViewTransition(update: () => void, kind?: string): void {
  if (!canTransition()) {
    update();
    return;
  }
  const root = document.documentElement;
  if (kind) root.dataset.vt = kind;
  const transition = document.startViewTransition(() => flushSync(update));
  void transition.finished.finally(() => {
    if (root.dataset.vt === kind) delete root.dataset.vt;
  });
}

/** Call once in the shell: releases a pending transition when the pathname has committed. */
export function useSettleViewTransition(): void {
  const { pathname } = useLocation();
  useLayoutEffect(() => {
    settle?.();
  }, [pathname]);
}

/**
 * Routes ordinary clicks on in-app links through transitionTo. It listens in the capture phase,
 * so it runs before React Router's <Link> handler, which then sees defaultPrevented and stands
 * down. Modified clicks, new-tab targets, downloads, API URLs and same-page links (filter and
 * query changes) are left alone so they stay instant.
 */
export function useLinkTransitions(): void {
  const navigate = useNavigate();
  useEffect(() => {
    const onClick = (event: MouseEvent) => {
      if (event.defaultPrevented || event.button !== 0) return;
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const target = event.target instanceof Element ? event.target.closest('a[href]') : null;
      if (!(target instanceof HTMLAnchorElement)) return;
      if ((target.target && target.target !== '_self') || target.hasAttribute('download')) return;
      const url = new URL(target.href, window.location.href);
      if (url.origin !== window.location.origin || url.pathname.startsWith('/api/')) return;
      if (url.pathname === window.location.pathname) return;
      if (!canTransition()) return;
      event.preventDefault();
      transitionTo(navigate, `${url.pathname}${url.search}${url.hash}`);
    };
    document.addEventListener('click', onClick, true);
    return () => document.removeEventListener('click', onClick, true);
  }, [navigate]);
}
