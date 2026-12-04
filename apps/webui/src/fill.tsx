/** Independent public entry: no administrator shell, authentication, or Ant Design imports. */
import { createRoot } from "react-dom/client";
import { FillPage } from "./pages/FillPage.js";

const root = document.getElementById("root");
if (!root) throw new Error("Missing fill root element");
const token = /^\/fill\/([A-Za-z0-9_-]{43})\/?$/.exec(window.location.pathname)?.[1];
createRoot(root).render(token ? <FillPage token={token} /> : <main role="alert">填报链接格式无效</main>);
