import React from "react";
import ReactDOM from "react-dom/client";
import WorkspaceAccess from "./components/WorkspaceAccess";
import ErrorBoundary from './components/ErrorBoundary';
import "./styles.css";

const rootEl = document.getElementById("root");
if (!rootEl) throw new Error("Root element not found");
try {
  if (localStorage.getItem('mg-theme') === 'dark') document.documentElement.dataset.theme = 'dark';
} catch { /* follow default theme when storage is unavailable */ }

ReactDOM.createRoot(rootEl).render(
  <React.StrictMode>
    <ErrorBoundary>
      <WorkspaceAccess />
    </ErrorBoundary>
  </React.StrictMode>,
);
