def get_geolocation(ip):
    # Temporary data for our prototype
    locations = {
        "203.0.113.10": {
            "country": "Test Country",
            "city": "Test City",
            "latitude": 20.5937,
            "longitude": 78.9629
        },
        "198.51.100.20": {
            "country": "Test Country",
            "city": "Test City",
            "latitude": 19.0760,
            "longitude": 72.8777
        }
    }

    return locations.get(
        ip,
        {
            "country": "Unknown",
            "city": "Unknown",
            "latitude": 0,
            "longitude": 0
        }
    )