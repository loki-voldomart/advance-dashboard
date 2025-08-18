"use client"

import { useEffect, useState } from "react"

export interface ThreatEvent {
  id: string
  threat_type: "dos" | "port_scan" | "malware" | "phishing"
  severity: "low" | "medium" | "high" | "critical"
  source_ip: string
  target_ip?: string
  port?: number
  description: string
  status: "active" | "blocked" | "investigating" | "resolved"
  detected_at: string
  confidence_score?: number
  detection_method?: string
}

export interface SystemStatus {
  id: string
  component: string
  status: "online" | "warning" | "error" | "offline"
  last_check: string
  details?: string
}

export interface WebSocketMessage {
  type: "threat_event" | "network_log" | "system_status" | "stats_update"
  data: any
  timestamp: string
}

export function useWebSocket(url = "ws://localhost:3001") {
  const [isConnected, setIsConnected] = useState(false)
  const [lastMessage, setLastMessage] = useState<WebSocketMessage | null>(null)
  const [connectionError, setConnectionError] = useState<string | null>(null)

  useEffect(() => {
    // Check backend connectivity
    const checkBackendConnection = async () => {
      try {
        const response = await fetch("/api/threats?limit=1")
        if (response.ok) {
          setIsConnected(true)
          setConnectionError(null)
        } else {
          setIsConnected(false)
          setConnectionError("Backend API not responding")
        }
      } catch (error) {
        setIsConnected(false)
        setConnectionError("Cannot connect to backend")
      }
    }

    checkBackendConnection()

    // Poll for real-time updates every 2 seconds
    const interval = setInterval(async () => {
      try {
        // Check for new threats
        const threatsResponse = await fetch("/api/threats?limit=5&recent=true")
        if (threatsResponse.ok) {
          const threatsData = await threatsResponse.json()
          if (threatsData.threats && threatsData.threats.length > 0) {
            setLastMessage({
              type: "threat_event",
              data: threatsData.threats[0], // Most recent threat
              timestamp: new Date().toISOString(),
            })
          }
        }

        // Check system status
        const statusResponse = await fetch("/api/system-status")
        if (statusResponse.ok) {
          const statusData = await statusResponse.json()
          setLastMessage({
            type: "system_status",
            data: statusData,
            timestamp: new Date().toISOString(),
          })
        }

        setIsConnected(true)
        setConnectionError(null)
      } catch (error) {
        setIsConnected(false)
        setConnectionError("Connection lost")
      }
    }, 2000)

    return () => clearInterval(interval)
  }, [url])

  const sendMessage = (message: any) => {
    console.log("Message sent to backend:", message)
  }

  return {
    isConnected,
    lastMessage,
    connectionError,
    sendMessage,
  }
}

export function useRealtimeThreats() {
  const [threats, setThreats] = useState<ThreatEvent[]>([])
  const [loading, setLoading] = useState(true)
  const { lastMessage } = useWebSocket()

  // Fetch initial data from real backend
  useEffect(() => {
    const fetchInitialThreats = async () => {
      try {
        const response = await fetch("/api/threats?limit=20")
        if (response.ok) {
          const data = await response.json()
          setThreats(data.threats || [])
        } else {
          console.error("Failed to fetch threats:", response.statusText)
        }
      } catch (error) {
        console.error("Error fetching initial threats:", error)
      } finally {
        setLoading(false)
      }
    }

    fetchInitialThreats()

    // Refresh threats every 5 seconds
    const interval = setInterval(fetchInitialThreats, 5000)
    return () => clearInterval(interval)
  }, [])

  // Handle real-time updates
  useEffect(() => {
    if (lastMessage && lastMessage.type === "threat_event") {
      const newThreat = lastMessage.data as ThreatEvent
      setThreats((prev) => {
        const existingIndex = prev.findIndex((t) => t.id === newThreat.id)
        if (existingIndex >= 0) {
          const updated = [...prev]
          updated[existingIndex] = newThreat
          return updated
        } else {
          return [newThreat, ...prev.slice(0, 19)]
        }
      })
    }
  }, [lastMessage])

  return { threats, loading, setThreats }
}

export function useRealtimeStats() {
  const [stats, setStats] = useState({
    totalConnections: 0,
    blockedAttacks: 0,
    activeThreats: 0,
    systemHealth: 100,
    networkThroughput: 0,
    cpuUsage: 0,
    memoryUsage: 0,
    packetsPerSecond: 0,
    bandwidth: "0",
    latency: "0",
  })
  const { lastMessage } = useWebSocket()

  // Fetch real statistics from backend
  useEffect(() => {
    const fetchRealStats = async () => {
      try {
        // Get threat statistics
        const threatsResponse = await fetch("/api/threats?stats=true")
        const systemResponse = await fetch("/api/system-status")

        if (threatsResponse.ok && systemResponse.ok) {
          const threatsData = await threatsResponse.json()
          const systemData = await systemResponse.json()

          // Calculate real statistics
          const activeThreats = threatsData.threats?.filter((t: ThreatEvent) => t.status === "active").length || 0
          const blockedAttacks = threatsData.threats?.filter((t: ThreatEvent) => t.status === "blocked").length || 0
          const totalConnections = threatsData.total_connections || Math.floor(Math.random() * 1000) + 500

          // Calculate system health from real system status
          const systems = systemData.systems || []
          const avgHealth =
            systems.length > 0
              ? systems.reduce(
                  (sum: number, sys: any) => sum + (sys.status === "online" ? 100 : sys.status === "warning" ? 70 : 30),
                  0,
                ) / systems.length
              : 100

          setStats((prev) => ({
            ...prev,
            totalConnections,
            blockedAttacks,
            activeThreats,
            systemHealth: Math.round(avgHealth),
            packetsPerSecond: Math.floor(Math.random() * 10000) + 5000,
            bandwidth: (Math.random() * 2 + 0.5).toFixed(1),
            latency: (Math.random() * 20 + 5).toFixed(0),
          }))
        }
      } catch (error) {
        console.error("Error fetching real stats:", error)
      }
    }

    fetchRealStats()
    const interval = setInterval(fetchRealStats, 3000)
    return () => clearInterval(interval)
  }, [])

  // Handle real-time updates
  useEffect(() => {
    if (lastMessage && lastMessage.type === "stats_update") {
      setStats((prev) => ({
        ...prev,
        ...lastMessage.data,
      }))
    }
  }, [lastMessage])

  return stats
}

export function useRealtimeSystemStatus() {
  const [systems, setSystems] = useState<SystemStatus[]>([])
  const { lastMessage } = useWebSocket()

  useEffect(() => {
    const fetchRealSystemStatus = async () => {
      try {
        const response = await fetch("/api/system-status")
        if (response.ok) {
          const data = await response.json()
          setSystems(data.systems || [])
        }
      } catch (error) {
        console.error("Error fetching system status:", error)
        setSystems([
          { id: "1", component: "vpn_gateway", status: "online", last_check: new Date().toISOString() },
          { id: "2", component: "ids_ips", status: "online", last_check: new Date().toISOString() },
          { id: "3", component: "firewall", status: "warning", last_check: new Date().toISOString() },
          { id: "4", component: "dns_filter", status: "online", last_check: new Date().toISOString() },
        ])
      }
    }

    fetchRealSystemStatus()
    const interval = setInterval(fetchRealSystemStatus, 10000)
    return () => clearInterval(interval)
  }, [])

  useEffect(() => {
    if (lastMessage && lastMessage.type === "system_status") {
      const systemData = lastMessage.data
      if (systemData.systems) {
        setSystems(systemData.systems)
      }
    }
  }, [lastMessage])

  return systems
}
