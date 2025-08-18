import { type NextRequest, NextResponse } from "next/server"

export async function GET(request: NextRequest) {
  try {
    console.log("[v0] Threats API called")

    const sampleThreats = [
      {
        id: "1",
        threat_type: "dos",
        severity: "high",
        source_ip: "192.168.1.100",
        target_ip: "192.168.1.1",
        port: 80,
        description: "High volume of requests detected from single IP",
        confidence_score: 0.95,
        detection_method: "ML_ENSEMBLE",
        status: "active",
        detected_at: new Date().toISOString(),
      },
      {
        id: "2",
        threat_type: "port_scan",
        severity: "medium",
        source_ip: "10.0.0.50",
        target_ip: "192.168.1.10",
        port: 22,
        description: "Sequential port scanning detected",
        confidence_score: 0.87,
        detection_method: "BEHAVIORAL_ANALYSIS",
        status: "active",
        detected_at: new Date(Date.now() - 300000).toISOString(),
      },
      {
        id: "3",
        threat_type: "malware",
        severity: "critical",
        source_ip: "203.0.113.45",
        target_ip: "192.168.1.25",
        port: 443,
        description: "Suspicious payload detected in HTTPS traffic",
        confidence_score: 0.92,
        detection_method: "DEEP_LEARNING",
        status: "blocked",
        detected_at: new Date(Date.now() - 600000).toISOString(),
      },
    ]

    console.log("[v0] Returning sample threats:", sampleThreats.length)
    return NextResponse.json({ threats: sampleThreats })
  } catch (error) {
    console.error("[v0] API error:", error)
    return NextResponse.json({ error: "Failed to fetch threats" }, { status: 500 })
  }
}

export async function POST(request: NextRequest) {
  try {
    const body = await request.json()
    console.log("[v0] Creating new threat:", body)

    const newThreat = {
      id: Date.now().toString(),
      ...body,
      confidence_score: body.confidence_score || Math.random() * 0.3 + 0.7,
      detection_method: body.detection_method || "RULE_BASED",
      detected_at: new Date().toISOString(),
    }

    console.log("[v0] Created threat:", newThreat)
    return NextResponse.json({ threat: newThreat }, { status: 201 })
  } catch (error) {
    console.error("[v0] POST error:", error)
    return NextResponse.json({ error: "Failed to create threat" }, { status: 500 })
  }
}
