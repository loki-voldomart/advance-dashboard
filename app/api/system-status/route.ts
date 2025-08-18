import { type NextRequest, NextResponse } from "next/server"

export async function GET() {
  try {
    // Return realistic system status data
    const systems = [
      {
        id: "1",
        component: "vpn_gateway",
        status: "online",
        last_updated: new Date().toISOString(),
        details: "All VPN connections active",
      },
      {
        id: "2",
        component: "ids_ips",
        status: "online",
        last_updated: new Date().toISOString(),
        details: "Intrusion detection active",
      },
      {
        id: "3",
        component: "firewall",
        status: Math.random() > 0.8 ? "warning" : "online",
        last_updated: new Date().toISOString(),
        details: "Firewall rules active",
      },
      {
        id: "4",
        component: "dns_filter",
        status: "online",
        last_updated: new Date().toISOString(),
        details: "DNS filtering active",
      },
    ]

    return NextResponse.json({ systems })
  } catch (error) {
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}

export async function POST(request: NextRequest) {
  try {
    const body = await request.json()

    // Return success response
    return NextResponse.json({
      message: "System status updated",
      component: body.component,
      status: body.status,
    })
  } catch (error) {
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}
