import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router";
import App from "./App";
import GuidedJudgeDemo from "./routes/GuidedJudgeDemo";
import PoisonedPdfLab from "./routes/PoisonedPdfLab";
import RedTeamArena from "./routes/RedTeamArena";
import RuntimeHarness from "./routes/RuntimeHarness";
import HitlQueue from "./routes/HitlQueue";
import BenchmarkCertifier from "./routes/BenchmarkCertifier";
import "./index.css";

const router = createBrowserRouter([
  {
    path: "/",
    element: <App />,
    children: [
      { index: true, element: <GuidedJudgeDemo /> },
      { path: "pdf-lab", element: <PoisonedPdfLab /> },
      { path: "arena", element: <RedTeamArena /> },
      { path: "harness", element: <RuntimeHarness /> },
      { path: "hitl", element: <HitlQueue /> },
      { path: "benchmarks", element: <BenchmarkCertifier /> },
    ],
  },
]);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <RouterProvider router={router} />
  </StrictMode>,
);
