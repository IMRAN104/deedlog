FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY global.json Directory.Build.props ./
COPY src/DeedLog.Core/DeedLog.Core.csproj src/DeedLog.Core/
COPY src/DeedLog.Api/DeedLog.Api.csproj src/DeedLog.Api/
RUN dotnet restore src/DeedLog.Api/DeedLog.Api.csproj
COPY src/DeedLog.Core/ src/DeedLog.Core/
COPY src/DeedLog.Api/ src/DeedLog.Api/
RUN dotnet publish src/DeedLog.Api/DeedLog.Api.csproj -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app .
RUN mkdir -p /data && chown app:app /data
USER app
ENV ASPNETCORE_URLS=http://+:8080 \
    DeedLog__DatabasePath=/data/deedlog.db \
    DeedLog__KeyPath=/data/log.key
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["dotnet", "DeedLog.Api.dll"]
