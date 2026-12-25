import { useCallback, useEffect, useState } from "react"

export type ViewId = "overview" | "certificates" | "agents" | "dns" | "audit"

const VIEW_PATHS: Record<ViewId, string> = {
  overview: "/",
  certificates: "/certificates",
  agents: "/agents",
  dns: "/dns",
  audit: "/audit",
}

const PATH_TO_VIEW = new Map<string, ViewId>([
  ["/", "overview"],
  ["/overview", "overview"],
  ["/certificates", "certificates"],
  ["/agents", "agents"],
  ["/dns", "dns"],
  ["/audit", "audit"],
])

export interface RouteState {
  view: ViewId
  selectedInstanceId: string | null
}

function readLocation(): RouteState {
  const path = window.location.pathname.replace(/\/+$/, "") || "/"
  const view = PATH_TO_VIEW.get(path) ?? "overview"
  const instance =
    view === "certificates"
      ? new URLSearchParams(window.location.search).get("instance")
      : null
  return {
    view,
    selectedInstanceId: instance && instance.trim() !== "" ? instance : null,
  }
}

export function useRoute() {
  const [route, setRoute] = useState<RouteState>(() => readLocation())

  useEffect(() => {
    const onPopState = () => setRoute(readLocation())
    window.addEventListener("popstate", onPopState)
    return () => window.removeEventListener("popstate", onPopState)
  }, [])

  const navigate = useCallback(
    (view: ViewId, options?: { instanceId?: string | null; replace?: boolean }) => {
      const basePath = VIEW_PATHS[view]
      const params = new URLSearchParams()
      if (view === "certificates" && options?.instanceId) {
        params.set("instance", options.instanceId)
      }
      const query = params.toString()
      const nextUrl = query ? `${basePath}?${query}` : basePath
      const currentUrl = `${window.location.pathname}${window.location.search}`
      if (nextUrl !== currentUrl) {
        if (options?.replace) {
          window.history.replaceState(null, "", nextUrl)
        } else {
          window.history.pushState(null, "", nextUrl)
        }
      }
      setRoute({
        view,
        selectedInstanceId:
          view === "certificates" ? (options?.instanceId ?? null) : null,
      })
    },
    [],
  )

  return {
    view: route.view,
    selectedInstanceId: route.selectedInstanceId,
    navigate,
  }
}
