import { ref } from "vue";

export const releaseUpdateRequired = ref(false);

export function markUnavailableFrontend(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  if (!/Failed to fetch dynamically imported module|error loading dynamically imported module|Importing a module script failed|Unable to preload CSS for/i.test(message)) return false;
  releaseUpdateRequired.value = true;
  return true;
}

export function observeFrontendPreloadFailure(): void {
  // Do not reload automatically: the page can contain an unsaved form. Vue's
  // error handler handles the rejected component loader without hiding other errors.
  window.addEventListener("vite:preloadError", (event) => {
    markUnavailableFrontend((event as Event & { payload?: unknown }).payload);
  });
}
