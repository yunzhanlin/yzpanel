import { createApp } from "vue";
import ElementPlus from "element-plus";
import zhCn from "element-plus/es/locale/lang/zh-cn";
import "element-plus/dist/index.css";
import "element-plus/theme-chalk/dark/css-vars.css";
import "./style.css";
import "./app-management.css";
import App from "./App.vue";
import {trackMobileWebInstall} from "./mobileWeb";
trackMobileWebInstall(window);
import { markUnavailableFrontend, observeFrontendPreloadFailure } from "./releaseUpdate";
observeFrontendPreloadFailure();
const app = createApp(App).use(ElementPlus, { locale: zhCn });
app.config.errorHandler = (error, _instance, info) => {
  if (!markUnavailableFrontend(error)) console.error(error, info);
};
app.mount("#app");
if ("serviceWorker" in navigator && window.isSecureContext) {
  void navigator.serviceWorker.register("/sw.js", { updateViaCache: "none" }).catch(() => { /* Normal web mode remains usable. */ });
}
