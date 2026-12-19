// Sync backend (Supabase project "workout-app", table pocketvault_vaults).
// The publishable key is safe to ship: row level security limits each signed-in user to their own
// encrypted row, and anonymous users get nothing.
export const SYNC = {
  url: 'https://fvyggpzdudlaoctzzmgk.supabase.co',
  key: 'sb_publishable_4AMhmKSBCpkxh7xhbV6q4w_bjuOs7vC',
};

// Where the PocketVault web app lives. The Chrome extension's "Open PocketVault app" link goes here.
// Change this to the hosted address (for example https://<name>.pages.dev/) once it's online.
export const APP_URL = 'https://aidenhenry52-oss.github.io/pocketvault/';
