import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { useAuth } from './AuthContext';

interface WatchlistContextType {
  watchlist: string[];
  toggleWatchlist: (caseId: string) => void;
  isWatchlisted: (caseId: string) => boolean;
  watchlistCount: number;
}

const WatchlistContext = createContext<WatchlistContextType>({
  watchlist: [],
  toggleWatchlist: () => {},
  isWatchlisted: () => false,
  watchlistCount: 0,
});

export const WatchlistProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user } = useAuth();
  const storageKey = user?.email ? `garud_watchlist_${user.email}` : 'garud_watchlist_guest';

  const [watchlist, setWatchlist] = useState<string[]>(() => {
    try {
      const saved = localStorage.getItem(storageKey);
      return saved ? JSON.parse(saved) : [];
    } catch {
      return [];
    }
  });

  // Re-sync watchlist when user switches
  useEffect(() => {
    try {
      const saved = localStorage.getItem(storageKey);
      setWatchlist(saved ? JSON.parse(saved) : []);
    } catch {
      setWatchlist([]);
    }
  }, [storageKey]);

  // Persist watchlist changes
  useEffect(() => {
    try {
      localStorage.setItem(storageKey, JSON.stringify(watchlist));
    } catch {
      // Storage quota or disabled
    }
  }, [watchlist, storageKey]);

  const toggleWatchlist = useCallback((caseId: string) => {
    if (!caseId) return;
    setWatchlist((prev) =>
      prev.includes(caseId) ? prev.filter((id) => id !== caseId) : [...prev, caseId]
    );
  }, []);

  const isWatchlisted = useCallback(
    (caseId: string) => (caseId ? watchlist.includes(caseId) : false),
    [watchlist]
  );

  return (
    <WatchlistContext.Provider
      value={{
        watchlist,
        toggleWatchlist,
        isWatchlisted,
        watchlistCount: watchlist.length,
      }}
    >
      {children}
    </WatchlistContext.Provider>
  );
};

export function useWatchlist() {
  return useContext(WatchlistContext);
}

