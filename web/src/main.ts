import { createApp } from "vue";
import { installPanelComponents } from "./elementPlus";
import "./style.css";
import "./app-management.css";
import App from "./App.vue";
import {trackMobileWebInstall} from "./mobileWeb";
trackMobileWebInstall(window);
import { markUnavailableFrontend, observeFrontendPreloadFailure } from "./releaseUpdate";
observeFrontendPreloadFailure();
const app = createApp(App);
installPanelComponents(app);
app.config.errorHandler = (error, _instance, info) => {
  if (!markUnavailableFrontend(error)) console.error(error, info);
};
app.mount("#app");
if ("serviceWorker" in navigator && window.isSecureContext) {
  void navigator.serviceWorker.register("/sw.js", { updateViaCache: "none" }).catch(() => { /* Normal web mode remains usable. */ });
}
