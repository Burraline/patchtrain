- **Reports:** each `report/1` finding has `fixed_version`, the vendor's
  fixed version of a system package when one is known (the version the
  reason shows as `(fix X)`), or null, and always null for any package that is
  not an rpm, deb or apk one, whose target is `package_target`. For a fix only Ubuntu Pro
  publishes, it is that Ubuntu Pro version. The property is optional, so
  the schema stays `report/1`.
