import React from "react";
import ReactDOM from "react-dom/client";
import { App } from "./App";
import "./styles.css";

// Apply the saved theme before first paint to avoid a flash. Dark is the
// default; the OS preference and the in-app toggle can override it.
const saved = localStorage.getItem("theme");
if (saved) document.documentElement.setAttribute("data-theme", saved);
else if (window.matchMedia("(prefers-color-scheme: light)").matches)
  document.documentElement.setAttribute("data-theme", "light");

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
